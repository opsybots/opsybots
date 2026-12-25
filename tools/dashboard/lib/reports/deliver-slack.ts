// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { weekStartOf } from "@/lib/week";
import type { ReportModel } from "@/lib/brief-compose";
import { buildSlackMessage } from "./slack-message";
import { logOpsError, logOpsInfo, OPS_EVENTS } from "@/lib/observability/ops-event";
import { appUrl } from "@/lib/app-url";
import { reportOpenHref } from "./open-href";
import { planSlackPosts, slackLedgerChannel } from "./slack-plan";
import { postToSlack, type SlackPostResult } from "@/lib/slack/post";
import type { SlackChannelsRepo } from "@/lib/tenancy/slack-channels-repo";
import {
  SLACK_CHANNEL_REFUSALS_MAX,
  SLACK_CHANNEL_RETRY_MS,
  SLACK_DELIVERY_BUDGET_MS,
  SLACK_POST_SPACING_MS,
} from "@/lib/jobs/limits";

export interface DeliverSlackAccount {
  tenantId: string;
  accountId: string;
  /** The account's current label, which names it in the brief whatever the stored report says. */
  label: string;
}

export interface DeliverSlackDeps {
  now(): number;
  sleep(ms: number): Promise<void>;
  appBaseUrl: string;
  listAccounts(): Promise<DeliverSlackAccount[]>;
  getWeekSnapshot(tenantId: string, accountId: string, week: string): Promise<ReportModel | null>;
  listDelivered(tenantId: string, week: string): Promise<{ accountId: string; channel: string }[]>;
  channels: Pick<SlackChannelsRepo, "list" | "forPost" | "recordPost" | "recordFailure">;
  post(url: string, message: { text: string; blocks: unknown[] }): Promise<SlackPostResult>;
}

type Outcome = "sent" | "skipped" | "failed";
type Tally = Record<Outcome, number>;

/** One account's brief as it goes to every channel that gets it. */
type Brief =
  | { kind: "ready"; text: string; blocks: unknown[]; redactions: number }
  | { kind: "none" }
  | { kind: "failed" };

/** Where one channel stands in this pass. */
interface ChannelRun {
  stopped: boolean;
  lastStart: number | null;
  /** A brief reached it this week, in this pass or an earlier one. */
  gotThrough: boolean;
  failureRecorded: boolean;
  /** Messages Slack has refused in this pass. */
  refusals: number;
  /** The last message Slack refused, with the revision it was refused at. */
  refusal: { revision: number; error: string } | null;
}

interface Pass {
  deps: DeliverSlackDeps;
  week: string;
  /** No post or report read starts from this time on. */
  deadline: number;
}

const newChannelRun = (gotThrough: boolean): ChannelRun => ({
  stopped: false,
  lastStart: null,
  gotThrough,
  failureRecorded: false,
  refusals: 0,
  refusal: null,
});

/** Only the name: an error's message can carry a webhook URL. */
const errorName = (e: unknown) => (e instanceof Error ? e.name : "unknown");

function logFailure(detail: Record<string, string>): void {
  logOpsError(OPS_EVENTS.reportDeliveryFailure, detail);
}

const logChannel = (channelId: string, code: string) =>
  logFailure({ scope: "slack-channel", channelId, code });

const overBudget = (pass: Pass, waitMs = 0) => pass.deps.now() + waitMs >= pass.deadline;

async function readBrief(pass: Pass, account: DeliverSlackAccount): Promise<Brief> {
  const { tenantId, accountId } = account;
  try {
    const snap = await pass.deps.getWeekSnapshot(tenantId, accountId, pass.week);
    if (!snap || snap.degraded) return { kind: "none" };
    // Destructured rather than passed whole: `redactions` is ours, and spreading it into the
    // webhook body would ship an internal counter to the customer's Slack workspace.
    const { text, blocks, redactions } = buildSlackMessage(
      snap,
      appUrl(reportOpenHref(accountId, pass.week), pass.deps.appBaseUrl),
      account,
    );
    return { kind: "ready", text, blocks, redactions };
  } catch (e) {
    logFailure({ scope: "account", channel: "slack", tenantId, accountId, error: errorName(e) });
    return { kind: "failed" };
  }
}

/** Waits until this channel may be posted to again; false if that is past the budget. */
async function waitForSpacing(pass: Pass, run: ChannelRun): Promise<boolean> {
  if (run.lastStart === null) return true;
  const wait = run.lastStart + SLACK_POST_SPACING_MS - pass.deps.now();
  if (wait <= 0) return true;
  if (overBudget(pass, wait)) return false;
  await pass.deps.sleep(wait);
  return true;
}

async function recordFailure(
  pass: Pass,
  tenantId: string,
  channelId: string,
  run: ChannelRun,
  failure: { revision: number; error: string; retryAt: Date | null },
): Promise<void> {
  run.failureRecorded = true;
  try {
    await pass.deps.channels.recordFailure({
      tenantId,
      id: channelId,
      ...failure,
      at: new Date(pass.deps.now()),
    });
  } catch (e) {
    logChannel(channelId, errorName(e));
  }
}

/** Reads the channel again, posts to it, and records what came of it. */
async function postBrief(
  pass: Pass,
  account: DeliverSlackAccount,
  channelId: string,
  run: ChannelRun,
  brief: Extract<Brief, { kind: "ready" }>,
): Promise<Outcome> {
  const { tenantId, accountId } = account;
  const target = await pass.deps.channels.forPost(tenantId, channelId, accountId);
  if (!target) return "skipped";
  const { revision } = target;
  run.lastStart = pass.deps.now();
  const result = await pass.deps.post(target.url, { text: brief.text, blocks: brief.blocks });

  if (result.ok) {
    run.gotThrough = true;
    if (brief.redactions > 0) {
      logOpsInfo(OPS_EVENTS.reportDeliveryRedaction, { channel: "slack", count: brief.redactions });
    }
    await pass.deps.channels.recordPost({
      tenantId,
      id: channelId,
      revision,
      accountId,
      week: pass.week,
      at: new Date(pass.deps.now()),
    });
    return "sent";
  }

  if (result.kind === "rate-limited") {
    run.stopped = true;
    return "skipped";
  }
  const { kind, error } = result;
  logChannel(channelId, error);
  if (kind === "message") {
    // Only this message was refused, so the channel goes on, up to a limit; see recordRefusals.
    run.refusal = { revision, error };
    run.refusals++;
    if (!run.gotThrough && run.refusals >= SLACK_CHANNEL_REFUSALS_MAX) run.stopped = true;
    return "failed";
  }
  run.stopped = true;
  const retryAt =
    kind === "channel" ? new Date(pass.deps.now() + SLACK_CHANNEL_RETRY_MS) : null;
  await recordFailure(pass, tenantId, channelId, run, { revision, error, retryAt });
  return "failed";
}

async function sendPair(
  pass: Pass,
  account: DeliverSlackAccount,
  channelId: string,
  run: ChannelRun,
  readOnce: () => Promise<Brief>,
): Promise<Outcome> {
  if (run.stopped || overBudget(pass)) return "skipped";
  const brief = await readOnce();
  if (brief.kind !== "ready") return brief.kind === "failed" ? "failed" : "skipped";
  try {
    if (!(await waitForSpacing(pass, run))) {
      run.stopped = true;
      return "skipped";
    }
    if (overBudget(pass)) return "skipped";
    return await postBrief(pass, account, channelId, run, brief);
  } catch (e) {
    // Going on after a sent brief could not be recorded would post every other account's brief
    // here unrecorded, and all of them again next pass.
    run.stopped = true;
    logChannel(channelId, errorName(e));
    return "failed";
  }
}

/**
 * A channel that refused messages and got nothing through all week is failing. One that did is not:
 * a brief refused for its content is refused every pass, and by then it is the only one left to send.
 */
async function recordRefusals(pass: Pass, tenantId: string, runs: Map<string, ChannelRun>) {
  for (const [channelId, run] of runs) {
    if (run.refusal && !run.gotThrough && !run.failureRecorded) {
      await recordFailure(pass, tenantId, channelId, run, { ...run.refusal, retryAt: null });
    }
  }
}

/** The pairs this tenant still owes this week, decided before any report is read. */
async function planTenant(pass: Pass, tenantId: string, accounts: DeliverSlackAccount[]) {
  const channels = await pass.deps.channels.list(tenantId);
  if (channels.length === 0) return { posts: [], reached: new Set<string>() };
  const delivered = await pass.deps.listDelivered(tenantId, pass.week);
  const posts = planSlackPosts({
    accountIds: accounts.map((a) => a.accountId),
    channels,
    delivered,
    now: new Date(pass.deps.now()),
  });
  // The channels some account's brief has already reached this week.
  const rows = new Set(delivered.map((d) => d.channel));
  const reached = new Set(
    channels.filter((c) => rows.has(slackLedgerChannel(c.id))).map((c) => c.id),
  );
  return { posts, reached };
}

async function deliverTenant(
  pass: Pass,
  tenantId: string,
  accounts: DeliverSlackAccount[],
  tally: Tally,
): Promise<void> {
  let plan: Awaited<ReturnType<typeof planTenant>>;
  try {
    plan = await planTenant(pass, tenantId, accounts);
  } catch (e) {
    logFailure({ scope: "tenant", tenantId, error: errorName(e) });
    tally.failed++;
    return;
  }

  const byId = new Map(accounts.map((a) => [a.accountId, a]));
  const briefs = new Map<string, Promise<Brief>>();
  const runs = new Map<string, ChannelRun>();
  for (const { accountId, channelId } of plan.posts) {
    const account = byId.get(accountId)!;
    const run = runs.get(channelId) ?? newChannelRun(plan.reached.has(channelId));
    runs.set(channelId, run);
    const readOnce = () => {
      const brief = briefs.get(accountId) ?? readBrief(pass, account);
      briefs.set(accountId, brief);
      return brief;
    };
    tally[await sendPair(pass, account, channelId, run, readOnce)]++;
  }
  await recordRefusals(pass, tenantId, runs);
}

/**
 * Post each active account's weekly brief to every Slack channel that covers it, once per week per
 * account and channel. Idempotent via the ledger. One channel, account or tenant failing does not
 * hold up the others, and what the budget leaves over goes in a later pass.
 */
export async function deliverSlackReports(deps: DeliverSlackDeps): Promise<Tally> {
  const start = deps.now();
  const pass: Pass = {
    deps,
    week: weekStartOf(new Date(start)),
    deadline: start + SLACK_DELIVERY_BUDGET_MS,
  };
  const tenants = new Map<string, DeliverSlackAccount[]>();
  for (const a of await deps.listAccounts()) {
    const accounts = tenants.get(a.tenantId);
    if (accounts) accounts.push(a);
    else tenants.set(a.tenantId, [a]);
  }
  const tally: Tally = { sent: 0, skipped: 0, failed: 0 };
  for (const [tenantId, accounts] of tenants) {
    await deliverTenant(pass, tenantId, accounts, tally);
  }
  return tally;
}

const channelsRepo = async () =>
  (await import("@/lib/tenancy/slack-channels-repo")).getSlackChannelsRepo();

export const liveDeliverSlackDeps: DeliverSlackDeps = {
  now: () => Date.now(),
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  get appBaseUrl() {
    return process.env.APP_BASE_URL ?? "";
  },
  listAccounts: async () => {
    const rows = await (await import("@/lib/tenancy/accounts-repo")).getAccountsRepo().listForSweep();
    return rows
      .filter((r) => r.status === "active")
      .map((r) => ({ tenantId: r.tenantId, accountId: r.accountId, label: r.label }));
  },
  getWeekSnapshot: async (tenantId, accountId, week) =>
    (await import("./report-source")).liveGetWeekSnapshot(tenantId, accountId, week),
  listDelivered: async (tenantId, week) =>
    (await import("@/lib/tenancy/report-deliveries-repo"))
      .getReportDeliveriesRepo()
      .listForWeek(tenantId, week),
  channels: {
    list: async (tenantId) => (await channelsRepo()).list(tenantId),
    forPost: async (tenantId, id, accountId) =>
      (await channelsRepo()).forPost(tenantId, id, accountId),
    recordPost: async (p) => (await channelsRepo()).recordPost(p),
    recordFailure: async (p) => (await channelsRepo()).recordFailure(p),
  },
  post: (url, message) => postToSlack(url, message),
};
