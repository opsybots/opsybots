// SPDX-License-Identifier: Apache-2.0
"use server";
import { revalidatePath } from "next/cache";
import { z } from "zod";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getMembershipsRepo } from "@/lib/tenancy/memberships-repo";
import { requireRole } from "@/lib/auth/rbac";
import { Forbidden } from "@/lib/auth/errors";
import { AUDIT_ACTIONS, type AuditAction } from "@/lib/audit/actions";
import { auditedGate, recordFor, auditBestEffort } from "@/lib/audit/gate";
import { requireTenantAccess } from "@/lib/entitlement/guard";
import { SLACK_CHANNEL_RETRY_MS } from "@/lib/jobs/limits";
import { SLACK_CHANNEL_NAME_MAX, SLACK_NAME_CONTROLS } from "@/lib/slack/channels-view";
import { slackErrorSentence } from "@/lib/slack/errors";
import { postToSlack } from "@/lib/slack/post";
import { parseSlackWebhookUrl } from "@/lib/slack/webhook-url";
import { getDb } from "@/lib/tenancy/db";
import { claimLease } from "@/lib/tenancy/job-lock";
import { getSlackChannelsRepo, type SlackCoverage } from "@/lib/tenancy/slack-channels-repo";

const PAGE = "/settings/notifications";
const ADMINS_ONLY = "Admins only.";
const MALFORMED = "That didn't work. Reload the page and try again.";
const GONE = "That channel no longer exists.";
const NO_ACCOUNT = "Choose at least one account.";
const WRITE_REFUSALS = {
  stale: "This channel changed since you opened it. Reload to see it.",
  missing: GONE,
  "no-accounts": NO_ACCOUNT,
} as const;
const TEST_TEXT = "OpsyBots test message. Weekly briefs will arrive in this channel.";
const TEST_COOLDOWN_MS = 10_000;
/** Above this many changed accounts an audit row holds counts: the lists would not fit its bound. */
const AUDIT_ACCOUNTS_MAX = 200;

export async function setMyWeeklyEmail(enabled: boolean): Promise<{ ok: boolean }> {
  const { userId, tenantId } = await resolveTenant();
  await getMembershipsRepo().setWeeklyEmail(userId, tenantId, enabled);
  revalidatePath(PAGE);
  return { ok: true };
}

async function requireAdmin(): Promise<{ ok: true } | { ok: false; message: string }> {
  try {
    await requireRole("admin");
    return { ok: true };
  } catch (e) {
    if (e instanceof Forbidden) return { ok: false, message: ADMINS_ONLY };
    throw e;
  }
}

export interface SaveSlackChannelInput {
  id?: string;
  revision?: number; // both when editing, neither when adding
  name: string;
  url?: string;
  coverage: "every" | "selected";
  accountIds: string[];
}

export type SlackActionResult = { ok: true; message?: string } | { ok: false; message: string };

const channelId = z.uuid();
const saveInput = z
  .object({
    id: channelId.optional(),
    // The column is a 4-byte integer, and Postgres raises on anything larger.
    revision: z.number().int().min(1).max(2_147_483_647).optional(),
    name: z.string().refine((name) => name.search(SLACK_NAME_CONTROLS) === -1),
    url: z.string().optional(),
    coverage: z.enum(["every", "selected"]),
    accountIds: z.array(z.string().regex(/^\d{12}$/)).max(1000),
  })
  .refine((v) => (v.id === undefined) === (v.revision === undefined));

const refuse = (message: string) => ({ ok: false as const, message });

/** What a committed write changed, for its audit row. Never the URL. */
function channelDetail(p: {
  name: string;
  coverage: SlackCoverage;
  previousCoverage?: SlackCoverage;
  added: string[];
  removed: string[];
  urlChanged: boolean;
}): Record<string, unknown> {
  const counts = p.added.length + p.removed.length > AUDIT_ACCOUNTS_MAX;
  const detail: Record<string, unknown> = { name: p.name, coverage: p.coverage };
  // When a channel began, or stopped, getting every account's brief.
  if (p.previousCoverage && p.previousCoverage !== p.coverage) {
    detail.previousCoverage = p.previousCoverage;
  }
  for (const [key, ids] of [
    ["accountsAdded", p.added],
    ["accountsRemoved", p.removed],
  ] as const) {
    if (ids.length === 0) continue;
    if (counts) detail[`${key}Count`] = ids.length;
    else detail[key] = ids;
  }
  if (p.urlChanged) detail.urlChanged = true;
  return detail;
}

/** Add a channel, or change one when `id` and `revision` are given. */
export async function saveSlackChannel(input: SaveSlackChannelInput): Promise<SlackActionResult> {
  await requireTenantAccess();
  // Named before the input is validated, so a denial carries no target.
  const action: AuditAction =
    (input as { id?: unknown } | null | undefined)?.id === undefined
      ? AUDIT_ACTIONS.slackChannelAdded
      : AUDIT_ACTIONS.slackChannelChanged;
  const gate = await auditedGate("admin", action);
  if (!gate.ok) return refuse(ADMINS_ONLY);
  const { tenantId } = gate.ctx;

  const parsed = saveInput.safeParse(input);
  if (!parsed.success) return refuse(MALFORMED);
  const { id, revision, coverage, accountIds } = parsed.data;

  const name = parsed.data.name.trim();
  if (!name) return refuse("Give this channel a name.");
  // A name is shown in plain text and written to the activity log, which nobody can edit.
  if (name.toLowerCase().includes("hooks.slack.com")) {
    return refuse("That's a webhook URL. Give this channel a name.");
  }
  if (Array.from(name).length > SLACK_CHANNEL_NAME_MAX) {
    return refuse(`Use ${SLACK_CHANNEL_NAME_MAX} characters or fewer for the name.`);
  }
  // A blank URL keeps the saved one, which only a channel being edited has.
  const given = parsed.data.url?.trim() ?? "";
  let url: string | undefined;
  if (given || id === undefined) {
    const canonical = parseSlackWebhookUrl(given);
    if (!canonical) {
      return refuse(
        "Enter a Slack incoming webhook URL. It starts with https://hooks.slack.com/services/.",
      );
    }
    url = canonical;
  }
  if (coverage === "selected" && accountIds.length === 0) return refuse(NO_ACCOUNT);

  const repo = getSlackChannelsRepo();
  if (url) {
    const user = await repo.urlInUse(tenantId, url, id);
    if (user !== null) return refuse(`"${user}" already uses that webhook URL.`);
  }
  const lower = name.toLowerCase();
  const channels = await repo.list(tenantId);
  const taken = channels.find(
    (c) => c.id !== id && c.name.trim().toLowerCase() === lower,
  );
  if (taken) return refuse(`There is already a channel called "${taken.name}".`);

  const fields = { name, coverage, accountIds };
  const written =
    id === undefined
      ? await repo.create(tenantId, { ...fields, url: url! })
      : await repo.update(tenantId, id, revision!, { ...fields, url });
  if (!written.ok) return refuse(WRITE_REFUSALS[written.reason]);

  // The repository has committed, so a failed audit write must not answer as a failed save.
  await auditBestEffort(action, () =>
    recordFor(
      gate.ctx,
      action,
      "success",
      { type: "slack_channel", id: written.id, label: name },
      channelDetail({
        name,
        coverage,
        // Exact: the write only went through if nobody had changed the channel since `revision`.
        previousCoverage: channels.find((c) => c.id === id)?.coverage,
        added: written.added,
        // Those accounts still get their brief in an "every account" channel.
        removed: coverage === "every" ? [] : written.removed,
        urlChanged: id !== undefined && url !== undefined,
      }),
    ),
  );
  revalidatePath(PAGE);
  return { ok: true };
}

export async function removeSlackChannel(id: string): Promise<SlackActionResult> {
  await requireTenantAccess();
  const action = AUDIT_ACTIONS.slackChannelRemoved;
  const gate = await auditedGate("admin", action);
  if (!gate.ok) return refuse(ADMINS_ONLY);
  const parsed = channelId.safeParse(id);
  if (!parsed.success) return refuse(MALFORMED);

  const gone = await getSlackChannelsRepo().remove(gate.ctx.tenantId, parsed.data);
  if (!gone) return refuse(GONE);

  await auditBestEffort(action, () =>
    recordFor(
      gate.ctx,
      action,
      "success",
      { type: "slack_channel", id: parsed.data, label: gone.name },
      channelDetail({
        name: gone.name,
        coverage: gone.coverage,
        added: [],
        removed: gone.accountIds,
        urlChanged: false,
      }),
    ),
  );
  revalidatePath(PAGE);
  return { ok: true };
}

/** Post a fixed message to a saved channel, and mark the channel by what Slack says to it. */
export async function testSlackChannel(id: string): Promise<SlackActionResult> {
  await requireTenantAccess();
  const gate = await requireAdmin();
  if (!gate.ok) return gate;
  const parsed = channelId.safeParse(id);
  if (!parsed.success) return refuse(MALFORMED);

  const { tenantId } = await resolveTenant();
  const repo = getSlackChannelsRepo();
  const target = await repo.forTest(tenantId, parsed.data);
  if (!target) return refuse(GONE);
  // Never released: it expires, which is what spaces the tests out.
  if (!(await claimLease(getDb(), `slack-test:${parsed.data}`, TEST_COOLDOWN_MS))) {
    return refuse("A test was just sent. Try again in a few seconds.");
  }

  const result = await postToSlack(target.url, { text: TEST_TEXT });
  const at = new Date();
  const tested = { tenantId, id: parsed.data, revision: target.revision, at };
  if (result.ok) {
    await repo.recordTest(tested);
    revalidatePath(PAGE);
    return { ok: true, message: "Sent. Check the channel in Slack." };
  }
  if (result.kind === "rate-limited") return refuse("Slack is busy. Try again in a minute.");
  // Nothing retries a test, so a mark for one short outage would leave a working channel "Not
  // working" until the next brief or test, on every admin's Overview.
  if (result.kind === "temporary") return refuse("Slack didn't answer. Try again in a minute.");
  await repo.recordFailure({
    ...tested,
    error: result.error,
    retryAt: result.kind === "channel" ? new Date(at.getTime() + SLACK_CHANNEL_RETRY_MS) : null,
  });
  revalidatePath(PAGE);
  return refuse(slackErrorSentence(result.error));
}
