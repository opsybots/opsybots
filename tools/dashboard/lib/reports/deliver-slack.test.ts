// SPDX-License-Identifier: Apache-2.0
import { afterEach, beforeEach, describe, it, expect, vi } from "vitest";
import { deliverSlackReports, liveDeliverSlackDeps, type DeliverSlackDeps } from "./deliver-slack";
import type { ReportModel } from "@/lib/brief-compose";
import type { SlackPostResult } from "@/lib/slack/post";
import type { SlackChannel } from "@/lib/tenancy/slack-channels-repo";
import {
  SLACK_CHANNEL_RETRY_MS,
  SLACK_DELIVERY_BUDGET_MS,
  SLACK_POST_SPACING_MS,
} from "@/lib/jobs/limits";

// What the live deps read.
const { listForSweep, listForWeek, repo, postToSlack } = vi.hoisted(() => ({
  listForSweep: vi.fn(),
  listForWeek: vi.fn(),
  repo: { list: vi.fn(), forPost: vi.fn(), recordPost: vi.fn(), recordFailure: vi.fn() },
  postToSlack: vi.fn(),
}));
vi.mock("@/lib/tenancy/accounts-repo", () => ({ getAccountsRepo: () => ({ listForSweep }) }));
vi.mock("@/lib/tenancy/report-deliveries-repo", () => ({
  getReportDeliveriesRepo: () => ({ listForWeek }),
}));
vi.mock("@/lib/tenancy/slack-channels-repo", () => ({ getSlackChannelsRepo: () => repo }));
vi.mock("@/lib/slack/post", () => ({ postToSlack }));

const WEEK = "2026-06-15";
const START = Date.parse("2026-06-17T12:00:00Z");

const A = "111122223333";
const B = "444455556666";
const C = "777788889999";

const URL_ONE = "https://hooks.slack.com/services/example/one";
const URL_TWO = "https://hooks.slack.com/services/example/two";
const URL_ALL = "opaque-webhook-for-every-account";

function snap(over: Partial<ReportModel> = {}): ReportModel {
  return {
    generatedAt: `${WEEK}T13:00:00Z`, dateLine: "Week of June 15", windowDays: 7, dataVersion: "v1",
    modelId: "m", degraded: false, account: { label: "Stored", accountId: "a" },
    posture: { status: "attention" } as ReportModel["posture"],
    stats: { criticals: 1, highs: 1, costUsd: null, ranCount: 9, totalAgents: 9, actionableTotal: 2, runCostUsd: 0 },
    executive: { verdict: "v", paragraphs: [], complianceClause: null },
    technical: { paragraphs: [] }, priorities: [], pillars: [], pillarDetail: [], ...over,
  } as ReportModel;
}

const account = (accountId: string, tenantId = "t") => ({ tenantId, accountId, label: `L ${accountId}` });

interface FakeChannel {
  id: string;
  url: string;
  accounts: string[] | "every";
  tenantId?: string;
}

const internal: FakeChannel = { id: "all", url: URL_ALL, accounts: "every" };
const forA: FakeChannel = { id: "ca", url: URL_ONE, accounts: [A] };
const forB: FakeChannel = { id: "cb", url: URL_TWO, accounts: [B] };
const everyOne: FakeChannel = { id: "c1", url: URL_ONE, accounts: "every" };
const everyTwo: FakeChannel = { id: "c2", url: URL_TWO, accounts: "every" };

type Answer = SlackPostResult | ((url: string, accountId: string) => SlackPostResult);

/** An install in memory, on a clock that only moves when something says so. */
function world(o: {
  channels: FakeChannel[];
  accounts?: ReturnType<typeof account>[];
  answer?: Answer;
}) {
  let clock = START;
  const accounts = o.accounts ?? [account(A), account(B)];
  const ledger: { tenantId: string; accountId: string; channel: string }[] = [];
  const posts: { url: string; accountId: string; at: number; body: Record<string, unknown> }[] = [];
  const retryAt = new Map<string, Date | null>();
  const tenantOf = (c: FakeChannel) => c.tenantId ?? "t";

  const list = vi.fn(async (tenantId: string): Promise<SlackChannel[]> =>
    o.channels
      .filter((c) => tenantOf(c) === tenantId)
      .map((c) => ({
        id: c.id,
        name: `name of ${c.id}`,
        coverage: c.accounts === "every" ? "every" : "selected",
        accountIds: c.accounts === "every" ? [] : c.accounts,
        revision: 3,
        lastPostedAt: null,
        testedAt: null,
        failingSince: null,
        lastError: null,
        retryAt: retryAt.get(c.id) ?? null,
      })),
  );
  const forPost = vi.fn(async (_t: string, id: string, _a: string) => {
    const c = o.channels.find((x) => x.id === id);
    // Not the revision `list` gave: the channel was edited after the pass began.
    return c ? { url: c.url, revision: 4 } : null;
  });
  const recordPost = vi.fn(async (p: { tenantId: string; id: string; accountId: string }) => {
    ledger.push({ tenantId: p.tenantId, accountId: p.accountId, channel: `slack:${p.id}` });
  });
  const recordFailure = vi.fn(async (p: { id: string; retryAt: Date | null }) => {
    retryAt.set(p.id, p.retryAt);
  });
  const listDelivered = vi.fn(async (tenantId: string, _week: string) =>
    ledger.filter((r) => r.tenantId === tenantId),
  );
  const getWeekSnapshot = vi.fn(
    async (_t: string, _a: string, _w: string): Promise<ReportModel | null> => snap(),
  );
  const sleep = vi.fn(async (ms: number) => {
    clock += ms;
  });
  const post = vi.fn(async (url: string, message: { text: string; blocks: unknown[] }) => {
    const accountId = /account=(\d{12})/.exec(JSON.stringify(message))![1]!;
    posts.push({ url, accountId, at: clock - START, body: message });
    const a = o.answer ?? { ok: true };
    return typeof a === "function" ? a(url, accountId) : a;
  });

  const deps: DeliverSlackDeps = {
    now: () => clock,
    sleep,
    appBaseUrl: "https://app",
    listAccounts: async () => accounts,
    getWeekSnapshot,
    listDelivered,
    channels: { list, forPost, recordPost, recordFailure },
    post,
  };
  return {
    deps,
    posts,
    ledger,
    list,
    forPost,
    recordPost,
    recordFailure,
    listDelivered,
    getWeekSnapshot,
    sleep,
    post,
    advance: (ms: number) => {
      clock += ms;
    },
    run: () => deliverSlackReports(deps),
    /** Every post as (URL, account), in order. */
    sent: () => posts.map((p) => [p.url, p.accountId]),
  };
}

let stderr: ReturnType<typeof vi.spyOn>;
let consoles: ReturnType<typeof vi.spyOn>[];
beforeEach(() => {
  stderr = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
  consoles = (["log", "info", "warn", "error", "debug"] as const).map((m) =>
    vi.spyOn(console, m).mockImplementation(() => {}),
  );
});
afterEach(() => {
  vi.restoreAllMocks();
});

const markers = (): Record<string, unknown>[] =>
  stderr.mock.calls.map((c: unknown[]) => JSON.parse(String(c[0])) as Record<string, unknown>);
const logged = () =>
  [stderr, ...consoles].flatMap((s) => s.mock.calls.map((c: unknown[]) => c.map(String).join(" "))).join("\n");

const refused = (kind: "message" | "channel" | "temporary", error: string): SlackPostResult => ({
  ok: false,
  kind,
  error,
});

/** Refuses everything sent to URL_ONE, and accepts the rest. */
const oneAnswers =
  (r: SlackPostResult) =>
  (url: string): SlackPostResult =>
    url === URL_ONE ? r : { ok: true };

describe("who gets which brief", () => {
  it("sends each channel exactly its own accounts' briefs, and records each pair", async () => {
    const w = world({ channels: [internal, forA, forB], accounts: [account(A), account(B), account(C)] });
    expect(await w.run()).toEqual({ sent: 5, skipped: 0, failed: 0 });
    expect(w.sent()).toEqual([
      [URL_ALL, A],
      [URL_ONE, A],
      [URL_ALL, B],
      [URL_TWO, B],
      [URL_ALL, C],
    ]);
    expect(w.recordPost.mock.calls[1]![0]).toEqual({
      tenantId: "t", id: "ca", revision: 4, accountId: A, week: WEEK, at: new Date(START),
    });
  });

  it("asks the channel again before each post, for that tenant, channel and account", async () => {
    const w = world({ channels: [forA, forB] });
    await w.run();
    expect(w.forPost.mock.calls).toEqual([["t", "ca", A], ["t", "cb", B]]);
  });

  it("keeps one tenant's accounts away from another's channels", async () => {
    const w = world({
      channels: [everyOne, { ...everyTwo, tenantId: "u" }],
      accounts: [account(A), account(B, "u")],
    });
    await w.run();
    expect(w.sent()).toEqual([[URL_ONE, A], [URL_TWO, B]]);
  });

  it("posts where forPost says now, not where the channel was when the pass began", async () => {
    const w = world({ channels: [forA] });
    w.forPost.mockResolvedValue({ url: URL_TWO, revision: 4 });
    await w.run();
    expect(w.sent()).toEqual([[URL_TWO, A]]);
    expect(w.recordPost.mock.calls[0]![0]).toMatchObject({ revision: 4 });
  });

  it("posts nothing when forPost answers null, and does not call it a failure", async () => {
    const w = world({ channels: [forA] });
    w.forPost.mockResolvedValue(null);
    expect(await w.run()).toEqual({ sent: 0, skipped: 1, failed: 0 });
    expect(w.sent()).toEqual([]);
    expect(w.recordFailure).not.toHaveBeenCalled();
    expect(markers()).toEqual([]);
  });

  it("sends nothing already in the ledger, and reads no report when nothing is pending", async () => {
    const w = world({ channels: [internal, forA] });
    await w.run();
    w.getWeekSnapshot.mockClear();
    w.posts.length = 0;
    expect(await w.run()).toEqual({ sent: 0, skipped: 0, failed: 0 });
    expect(w.sent()).toEqual([]);
    expect(w.getWeekSnapshot).not.toHaveBeenCalled();
    expect(w.listDelivered).toHaveBeenLastCalledWith("t", WEEK);
  });

  it("reads no ledger and no report for a tenant with no channels", async () => {
    const w = world({ channels: [] });
    expect(await w.run()).toEqual({ sent: 0, skipped: 0, failed: 0 });
    expect(w.listDelivered).not.toHaveBeenCalled();
    expect(w.getWeekSnapshot).not.toHaveBeenCalled();
  });

  it("reads each account's report once, however many channels get it", async () => {
    const w = world({ channels: [everyOne, everyTwo], accounts: [account(A)] });
    await w.run();
    expect(w.sent()).toEqual([[URL_ONE, A], [URL_TWO, A]]);
    expect(w.getWeekSnapshot.mock.calls).toEqual([["t", A, WEEK]]);
  });

  it.each([["missing", null], ["degraded", snap({ degraded: true })]])(
    "skips a %s report: no post, no record",
    async (_name, report) => {
      const w = world({ channels: [everyOne, everyTwo], accounts: [account(A)] });
      w.getWeekSnapshot.mockResolvedValue(report);
      expect(await w.run()).toEqual({ sent: 0, skipped: 2, failed: 0 });
      expect(w.sent()).toEqual([]);
      expect(w.forPost).not.toHaveBeenCalled();
      expect(w.recordPost).not.toHaveBeenCalled();
      expect(w.recordFailure).not.toHaveBeenCalled();
      expect(w.getWeekSnapshot).toHaveBeenCalledTimes(1);
    },
  );

  it("sends only text and blocks, under the current label, linked to that account's report", async () => {
    const w = world({ channels: [forA] });
    w.deps.appBaseUrl = "https://dash.example.com/app/";
    await w.run();
    const body = w.posts[0]!.body;
    expect(Object.keys(body).sort()).toEqual(["blocks", "text"]);
    const json = JSON.stringify(body);
    expect(json).toContain(`Weekly brief: L ${A} (${A})`);
    // Slack wants "&" escaped inside a link.
    expect(json).toContain(`<https://dash.example.com/app/api/reports/open?account=${A}&amp;week=${WEEK}|View the full report>`);
    expect(json).not.toContain("app//");
  });

  it("marks a redaction after a post that got through, and only then", async () => {
    const report = snap({
      priorities: [{ title: "Open i-0123456789abcdef0", severity: "high", rationale: "r", resources: ["i-0123456789abcdef0"] }] as unknown as ReportModel["priorities"],
    });
    const ok = world({ channels: [forA] });
    ok.getWeekSnapshot.mockResolvedValue(report);
    await ok.run();
    expect(JSON.stringify(ok.posts[0]!.body)).not.toContain("i-0123456789abcdef0");
    expect(markers()).toEqual([
      expect.objectContaining({ opsEvent: "report_delivery_redaction", channel: "slack", count: expect.any(Number) }),
    ]);

    stderr.mockClear();
    const bad = world({ channels: [forA], answer: refused("temporary", "timeout") });
    bad.getWeekSnapshot.mockResolvedValue(report);
    await bad.run();
    expect(markers().map((m) => m.opsEvent)).toEqual(["report_delivery_failure"]);
  });
});

describe("what Slack's answer does", () => {
  it("channel: stops that channel, retries in an hour, and holds up no other", async () => {
    const w = world({
      channels: [internal, everyOne, forB],
      answer: oneAnswers(refused("channel", "no_service")),
    });
    expect(await w.run()).toEqual({ sent: 3, skipped: 1, failed: 1 });
    expect(w.sent()).toEqual([[URL_ALL, A], [URL_ONE, A], [URL_ALL, B], [URL_TWO, B]]);
    expect(w.recordFailure.mock.calls).toEqual([
      [{ tenantId: "t", id: "c1", revision: 4, error: "no_service", retryAt: new Date(START + SLACK_CHANNEL_RETRY_MS), at: new Date(START) }],
    ]);
    expect(markers()).toEqual([
      expect.objectContaining({ opsEvent: "report_delivery_failure", level: "error", scope: "slack-channel", channelId: "c1", code: "no_service" }),
    ]);
  });

  it("temporary: stops that channel for this pass, and tries it again next pass", async () => {
    const w = world({ channels: [everyOne, everyTwo], answer: oneAnswers(refused("temporary", "timeout")) });
    expect(await w.run()).toEqual({ sent: 2, skipped: 1, failed: 1 });
    expect(w.sent()).toEqual([[URL_ONE, A], [URL_TWO, A], [URL_TWO, B]]);
    expect(w.recordFailure.mock.calls.map((c) => c[0])).toEqual([
      expect.objectContaining({ id: "c1", revision: 4, error: "timeout", retryAt: null }),
    ]);
  });

  it("rate-limited: stops that channel without recording a failure or logging", async () => {
    const w = world({ channels: [everyOne, everyTwo], answer: oneAnswers({ ok: false, kind: "rate-limited" }) });
    expect(await w.run()).toEqual({ sent: 2, skipped: 2, failed: 0 });
    expect(w.sent()).toEqual([[URL_ONE, A], [URL_TWO, A], [URL_TWO, B]]);
    expect(w.recordFailure).not.toHaveBeenCalled();
    expect(markers()).toEqual([]);
  });

  it("message, then ok: the next account is posted and no failure is recorded", async () => {
    const w = world({
      channels: [forA, everyTwo],
      answer: (url, id) => (url === URL_TWO && id === A ? refused("message", "invalid_payload") : { ok: true }),
    });
    expect(await w.run()).toEqual({ sent: 2, skipped: 0, failed: 1 });
    expect(w.sent()).toEqual([[URL_ONE, A], [URL_TWO, A], [URL_TWO, B]]);
    expect(w.recordFailure).not.toHaveBeenCalled();
    expect(markers()).toEqual([expect.objectContaining({ channelId: "c2", code: "invalid_payload" })]);
  });

  it("message for every account: one failure, after the last post", async () => {
    const w = world({ channels: [everyOne], answer: refused("message", "invalid_payload") });
    // Counted here and asserted after: the code under test swallows a throw from recordFailure.
    let postedBefore = 0;
    w.recordFailure.mockImplementation(async () => {
      postedBefore = w.posts.length;
    });
    expect(await w.run()).toEqual({ sent: 0, skipped: 0, failed: 2 });
    expect(postedBefore).toBe(2);
    expect(w.sent()).toEqual([[URL_ONE, A], [URL_ONE, B]]);
    expect(w.recordFailure.mock.calls).toEqual([
      [expect.objectContaining({ id: "c1", revision: 4, error: "invalid_payload", retryAt: null })],
    ]);
  });

  it("message, twice with different codes: the last refusal is the one recorded", async () => {
    const w = world({
      channels: [everyOne],
      answer: (_url, id) => refused("message", id === A ? "http_400" : "invalid_payload"),
    });
    await w.run();
    expect(w.recordFailure.mock.calls).toEqual([
      [expect.objectContaining({ error: "invalid_payload" })],
    ]);
  });

  const twelve = Array.from({ length: 12 }, (_, i) => account(String(500000000000 + i)));

  it("message, ten times with nothing through: stops that channel for this pass", async () => {
    const w = world({
      channels: [everyOne, everyTwo],
      accounts: twelve,
      answer: oneAnswers(refused("message", "http_400")),
    });
    expect(await w.run()).toEqual({ sent: 12, skipped: 2, failed: 10 });
    expect(w.sent().filter(([url]) => url === URL_ONE)).toHaveLength(10);
    expect(w.sent().filter(([url]) => url === URL_TWO)).toHaveLength(12);
    expect(w.recordFailure.mock.calls).toEqual([
      [expect.objectContaining({ id: "c1", error: "http_400", retryAt: null })],
    ]);
  });

  it("message, many times after one got through: the channel is not stopped", async () => {
    const w = world({
      channels: [everyOne],
      accounts: twelve,
      answer: (_url, id) =>
        id === twelve[0]!.accountId ? { ok: true } : refused("message", "http_400"),
    });
    expect(await w.run()).toEqual({ sent: 1, skipped: 0, failed: 11 });
    expect(w.posts).toHaveLength(12);
    // Nor on the next pass, where only the ledger says that one got through.
    w.posts.length = 0;
    expect(await w.run()).toEqual({ sent: 0, skipped: 0, failed: 11 });
    expect(w.posts).toHaveLength(11);
    expect(w.recordFailure).not.toHaveBeenCalled();
  });

  it("message, then rate-limited: the refusal is still recorded", async () => {
    const w = world({
      channels: [everyOne],
      answer: (_url, id) => (id === A ? refused("message", "http_400") : { ok: false, kind: "rate-limited" }),
    });
    await w.run();
    expect(w.recordFailure.mock.calls).toEqual([
      [expect.objectContaining({ error: "http_400", retryAt: null })],
    ]);
  });

  it("message, then channel: only the channel's failure is recorded", async () => {
    const w = world({
      channels: [everyOne],
      answer: (_url, id) => (id === A ? refused("message", "http_400") : refused("channel", "http_404")),
    });
    await w.run();
    expect(w.recordFailure.mock.calls).toEqual([
      [expect.objectContaining({ error: "http_404" })],
    ]);
  });
});

describe("a refused message on a channel that works", () => {
  const refusesA = (_url: string, id: string): SlackPostResult =>
    id === A ? refused("message", "invalid_payload") : { ok: true };

  it("is never a failure, in this pass or a later one of the same week", async () => {
    const w = world({ channels: [everyOne], answer: refusesA });
    expect(await w.run()).toEqual({ sent: 1, skipped: 0, failed: 1 });
    expect(w.recordFailure).not.toHaveBeenCalled();
    w.posts.length = 0;
    expect(await w.run()).toEqual({ sent: 0, skipped: 0, failed: 1 });
    expect(w.sent()).toEqual([[URL_ONE, A]]);
    expect(w.recordFailure).not.toHaveBeenCalled();
  });

  it("is still a failure on each pass while nothing has got through all week", async () => {
    const w = world({ channels: [everyOne], answer: refused("message", "invalid_payload") });
    await w.run();
    w.recordFailure.mockClear();
    await w.run();
    expect(w.recordFailure.mock.calls).toEqual([
      [expect.objectContaining({ id: "c1", error: "invalid_payload", retryAt: null })],
    ]);
  });

  it.each(["slack:c2", "slack:c10", "email", "slack"])(
    "does not count a %s ledger row as this channel having got through",
    async (channel) => {
      const w = world({ channels: [everyOne], accounts: [account(A)], answer: refusesA });
      w.ledger.push({ tenantId: "t", accountId: B, channel });
      await w.run();
      expect(w.recordFailure).toHaveBeenCalledTimes(1);
    },
  );
});

describe("pace and budget", () => {
  it("keeps posts to one channel apart, and does not make other channels wait", async () => {
    const w = world({ channels: [everyOne, everyTwo] });
    await w.run();
    expect(w.posts.map((p) => [p.url, p.at])).toEqual([
      [URL_ONE, 0],
      [URL_TWO, 0],
      [URL_ONE, SLACK_POST_SPACING_MS],
      [URL_TWO, SLACK_POST_SPACING_MS],
    ]);
  });

  it("measures the gap from the start of the post before", async () => {
    const w = world({ channels: [everyOne] });
    w.post.mockImplementationOnce(async () => {
      w.advance(400);
      return { ok: true };
    });
    await w.run();
    expect(w.sleep.mock.calls).toEqual([[SLACK_POST_SPACING_MS - 400]]);
  });

  it("waits before it asks the channel again", async () => {
    const w = world({ channels: [everyOne] });
    await w.run();
    expect(w.sleep.mock.invocationCallOrder[0]!).toBeLessThan(w.forPost.mock.invocationCallOrder[1]!);
  });

  it("starts no post and no report read once the budget has passed", async () => {
    const w = world({ channels: [everyOne] });
    w.post.mockImplementationOnce(async () => {
      w.advance(SLACK_DELIVERY_BUDGET_MS);
      return { ok: true };
    });
    expect(await w.run()).toEqual({ sent: 1, skipped: 1, failed: 0 });
    expect(w.post).toHaveBeenCalledTimes(1);
    expect(w.getWeekSnapshot.mock.calls).toEqual([["t", A, WEEK]]);
  });

  it("starts no post when the report read used up the budget", async () => {
    const w = world({ channels: [everyOne] });
    w.getWeekSnapshot.mockImplementation(async () => {
      w.advance(SLACK_DELIVERY_BUDGET_MS);
      return snap();
    });
    expect(await w.run()).toEqual({ sent: 0, skipped: 2, failed: 0 });
    expect(w.forPost).not.toHaveBeenCalled();
    expect(w.post).not.toHaveBeenCalled();
  });

  it("skips the wait when it would pass the budget", async () => {
    const w = world({ channels: [everyOne], accounts: [account(A), account(B), account(C)] });
    w.getWeekSnapshot.mockImplementationOnce(async () => {
      w.advance(SLACK_DELIVERY_BUDGET_MS - 500);
      return snap();
    });
    expect(await w.run()).toEqual({ sent: 1, skipped: 2, failed: 0 });
    expect(w.sleep).not.toHaveBeenCalled();
    expect(w.post).toHaveBeenCalledTimes(1);
    expect(w.getWeekSnapshot.mock.calls.map((c) => c[1])).toEqual([A, B]);
  });
});

describe("throws", () => {
  const boom = () => Object.assign(new Error(`MARKER-MESSAGE ${URL_ONE}`), { name: "BoomError" });

  it("a report read affects that account only, and is read and logged once", async () => {
    const w = world({ channels: [everyOne, everyTwo] });
    w.getWeekSnapshot.mockRejectedValueOnce(boom());
    expect(await w.run()).toEqual({ sent: 2, skipped: 0, failed: 2 });
    expect(w.sent()).toEqual([[URL_ONE, B], [URL_TWO, B]]);
    expect(w.getWeekSnapshot.mock.calls.map((c) => c[1])).toEqual([A, B]);
    expect(markers()).toEqual([
      expect.objectContaining({
        scope: "account",
        channel: "slack",
        tenantId: "t",
        accountId: A,
        error: "BoomError",
      }),
    ]);
  });

  it.each(["forPost", "recordPost", "post"] as const)(
    "%s stops that channel for this pass and logs once; the others go on",
    async (which) => {
      const w = world({ channels: [everyOne, everyTwo] });
      w[which].mockRejectedValueOnce(boom());
      expect(await w.run()).toEqual({ sent: 2, skipped: 1, failed: 1 });
      expect(w.sent().filter(([url]) => url === URL_TWO)).toEqual([[URL_TWO, A], [URL_TWO, B]]);
      expect(w.sent().filter(([url]) => url === URL_ONE)).toEqual(
        which === "recordPost" ? [[URL_ONE, A]] : [],
      );
      expect(markers()).toEqual([
        expect.objectContaining({ scope: "slack-channel", channelId: "c1", code: "BoomError" }),
      ]);
      expect(w.recordFailure).not.toHaveBeenCalled();
    },
  );

  it("recordFailure is logged and ignored", async () => {
    const w = world({
      channels: [everyOne],
      answer: (_url, id) => (id === A ? refused("message", "http_400") : refused("temporary", "network")),
    });
    w.recordFailure.mockRejectedValue(boom());
    expect(await w.run()).toEqual({ sent: 0, skipped: 0, failed: 2 });
    expect(w.recordFailure).toHaveBeenCalledTimes(1);
    expect(markers().map((m) => m.code)).toEqual(["http_400", "network", "BoomError"]);
  });

  it("a recordFailure throw after the last post does not stop the next channel's", async () => {
    const w = world({ channels: [everyOne, everyTwo], answer: refused("message", "http_400") });
    w.recordFailure.mockRejectedValue(boom());
    await w.run();
    expect(w.recordFailure.mock.calls.map((c) => c[0].id)).toEqual(["c1", "c2"]);
  });

  it.each(["list", "listDelivered"] as const)(
    "%s costs that tenant one failure, and the next tenant still gets its briefs",
    async (which) => {
      const w = world({
        channels: [everyOne, { ...everyTwo, tenantId: "u" }],
        accounts: [account(A), account(B, "u")],
      });
      w[which].mockRejectedValueOnce(boom());
      expect(await w.run()).toEqual({ sent: 1, skipped: 0, failed: 1 });
      expect(w.sent()).toEqual([[URL_TWO, B]]);
      expect(markers()).toEqual([
        expect.objectContaining({ scope: "tenant", tenantId: "t", error: "BoomError" }),
      ]);
    },
  );

  it("never logs a URL, a channel's name or an error message", async () => {
    const answers = [
      refused("channel", "no_service"),
      refused("temporary", "timeout"),
      refused("message", "invalid_payload"),
    ];
    for (const answer of answers) {
      await world({ channels: [everyOne, everyTwo], answer }).run();
    }
    for (const which of ["list", "listDelivered", "getWeekSnapshot", "forPost", "post", "recordPost", "recordFailure"] as const) {
      const w = world({
        channels: [everyOne, everyTwo],
        answer: which === "recordFailure" ? refused("channel", "no_service") : undefined,
      });
      w[which].mockRejectedValue(boom());
      await w.run();
    }
    const all = logged();
    expect(all).toContain("BoomError");
    expect(all).not.toContain("hooks.slack.com");
    expect(all).not.toContain("name of");
    expect(all).not.toContain("MARKER-MESSAGE");
  });
});

describe("the live deps", () => {
  it("list active accounts with their labels", async () => {
    listForSweep.mockResolvedValue([
      { tenantId: "t", accountId: A, label: "Acme Retail", status: "active" },
      { tenantId: "t", accountId: B, label: "B", status: "pending" },
      { tenantId: "t", accountId: C, label: "C", status: "active" },
    ]);
    expect(await liveDeliverSlackDeps.listAccounts()).toEqual([
      { tenantId: "t", accountId: A, label: "Acme Retail" },
      { tenantId: "t", accountId: C, label: "C" },
    ]);
  });

  it("read the ledger, the channels and the poster they are named for", async () => {
    await liveDeliverSlackDeps.listDelivered("t", WEEK);
    expect(listForWeek).toHaveBeenCalledWith("t", WEEK);
    await liveDeliverSlackDeps.channels.list("t");
    expect(repo.list).toHaveBeenCalledWith("t");
    await liveDeliverSlackDeps.channels.forPost("t", "c1", A);
    expect(repo.forPost).toHaveBeenCalledWith("t", "c1", A);
    const sentAt = new Date(START);
    const p = { tenantId: "t", id: "c1", revision: 1, accountId: A, week: WEEK, at: sentAt };
    await liveDeliverSlackDeps.channels.recordPost(p);
    expect(repo.recordPost).toHaveBeenCalledWith(p);
    const f = { tenantId: "t", id: "c1", revision: 1, error: "timeout", retryAt: null, at: sentAt };
    await liveDeliverSlackDeps.channels.recordFailure(f);
    expect(repo.recordFailure).toHaveBeenCalledWith(f);
    const message = { text: "x", blocks: [] };
    await liveDeliverSlackDeps.post(URL_ONE, message);
    expect(postToSlack).toHaveBeenCalledWith(URL_ONE, message);
  });

  it("run on the real clock", async () => {
    vi.useFakeTimers({ now: START });
    try {
      expect(liveDeliverSlackDeps.now()).toBe(START);
      const slept = liveDeliverSlackDeps.sleep(1000);
      await vi.advanceTimersByTimeAsync(1000);
      await slept;
    } finally {
      vi.useRealTimers();
    }
  });
});
