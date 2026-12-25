// SPDX-License-Identifier: Apache-2.0
import { afterEach, describe, it, expect, vi } from "vitest";
import { deliverReports, liveDeliverDeps, type DeliverDeps } from "./deliver";
import { deliverSlackReports, type DeliverSlackDeps } from "./deliver-slack";
import type { ReportModel } from "@/lib/brief-compose";

// What the live deps' listAccounts reads.
const { listForSweep } = vi.hoisted(() => ({ listForSweep: vi.fn() }));
vi.mock("@/lib/tenancy/accounts-repo", () => ({ getAccountsRepo: () => ({ listForSweep }) }));

const WEEK = "2026-06-15";
const NOW = new Date("2026-06-17T12:00:00Z"); // a Wed in that week -> weekStartOf = 2026-06-15

function snap(over: Partial<ReportModel> = {}): ReportModel {
  return {
    generatedAt: `${WEEK}T13:00:00Z`, dateLine: "Week of June 15", windowDays: 7, dataVersion: "v1",
    modelId: "m", degraded: false, account: { label: "Acme", accountId: "a" },
    posture: { status: "attention" } as ReportModel["posture"],
    stats: { criticals: 1, highs: 1, costUsd: null, ranCount: 9, totalAgents: 9, actionableTotal: 2, runCostUsd: 0 },
    executive: { verdict: "v", paragraphs: [], complianceClause: null },
    technical: { paragraphs: [] }, priorities: [], pillars: [], pillarDetail: [], ...over,
  } as ReportModel;
}

function deps(over: Partial<DeliverDeps> = {}): DeliverDeps {
  return {
    now: NOW,
    appBaseUrl: "https://app",
    listAccounts: async () => [{ tenantId: "t", accountId: "a", label: "a" }],
    getWeekSnapshot: async () => snap(),
    hasDelivered: async () => false,
    listRecipients: async () => [{ userId: "u", email: "x@y.com", unsubscribeToken: "tok" }],
    send: vi.fn(async () => {}),
    recordDelivery: vi.fn(async () => {}),
    ...over,
  };
}

describe("deliverReports", () => {
  it("sends to each recipient and records the delivery once", async () => {
    const d = deps();
    const r = await deliverReports(d);
    expect(d.send).toHaveBeenCalledTimes(1);
    expect(d.recordDelivery).toHaveBeenCalledWith("t", "a", WEEK, "email", 1);
    expect(r.sent).toBe(1);
  });
  it("names the account by its current label, not the label the report was stored with", async () => {
    const d = deps({
      listAccounts: async () => [{ tenantId: "t", accountId: "111122223333", label: "Acme Retail" }],
      getWeekSnapshot: async () => snap({ account: { label: "111122223333", accountId: "111122223333" } }),
    });
    await deliverReports(d);
    const [, email] = (d.send as ReturnType<typeof vi.fn>).mock.calls[0]!;
    expect(email.subject).toContain("Acme Retail (111122223333)");
    expect(email.html).toContain("Acme Retail (111122223333)");
  });
  it("links each account's brief to the report of that account", async () => {
    const d = deps({
      listAccounts: async () => [
        { tenantId: "t", accountId: "111122223333", label: "A" },
        { tenantId: "t", accountId: "444455556666", label: "B" },
      ],
    });
    await deliverReports(d);
    const emails = (d.send as ReturnType<typeof vi.fn>).mock.calls.map((c) => c[1]);
    for (const [i, id] of ["111122223333", "444455556666"].entries()) {
      const url = `https://app/api/reports/open?account=${id}&week=${WEEK}`;
      // HTML escapes the "&" in the attribute; the plain-text part carries the URL as it is.
      expect(emails[i].html).toContain(`href="${url.replace("&", "&amp;")}"`);
      expect(emails[i].text).toContain(`View the full report: ${url}\n`);
    }
  });
  it("skips a degraded brief, a missing brief, and an already-delivered week (no send, no record)", async () => {
    for (const over of [{ getWeekSnapshot: async () => snap({ degraded: true }) }, { getWeekSnapshot: async () => null }, { hasDelivered: async () => true }]) {
      const d = deps(over as Partial<DeliverDeps>);
      const r = await deliverReports(d);
      expect(d.send).not.toHaveBeenCalled();
      expect(d.recordDelivery).not.toHaveBeenCalled();
      expect(r.skipped).toBe(1);
    }
  });
  // The report is read from the connected account's own bucket, so a week that is already done reads nothing.
  it("asks whether the week was sent before it reads the report", async () => {
    const getWeekSnapshot = vi.fn(async () => snap());
    await deliverReports(deps({ getWeekSnapshot, hasDelivered: async () => true }));
    expect(getWeekSnapshot).not.toHaveBeenCalled();
  });
  it("names no recipient in the log when a send fails", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    const stderr = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const refused = Object.assign(new Error("Email address is not verified: x@y.com"), { name: "MessageRejected" });
    await deliverReports(deps({ send: vi.fn(async () => { throw refused; }) }));
    const logged = log.mock.calls.flat().map(String).join(" ");
    expect(logged).toContain("MessageRejected");
    expect(logged).not.toContain("x@y.com");
    log.mockRestore();
    stderr.mockRestore();
  });
  it("skips when there are no opted-in recipients (no record)", async () => {
    const d = deps({ listRecipients: async () => [] });
    await deliverReports(d);
    expect(d.recordDelivery).not.toHaveBeenCalled();
  });
  it("isolates a per-recipient send failure but still records what was delivered", async () => {
    const send = vi.fn().mockRejectedValueOnce(new Error("bounce")).mockResolvedValue(undefined);
    const d = deps({
      listRecipients: async () => [
        { userId: "u1", email: "a@y.com", unsubscribeToken: "t1" },
        { userId: "u2", email: "b@y.com", unsubscribeToken: "t2" },
      ],
      send,
    });
    const r = await deliverReports(d);
    expect(send).toHaveBeenCalledTimes(2);
    expect(d.recordDelivery).toHaveBeenCalledWith("t", "a", WEEK, "email", 1); // one succeeded
    expect(r.sent).toBe(1);
  });
  it("does not record when every send fails", async () => {
    const d = deps({ send: vi.fn(async () => { throw new Error("down"); }) });
    // Every send fails, so this hits both the per-recipient console.error("[deliver] send
    // failed"...) and the all-recipients report_delivery_failure marker, the latter a raw
    // stream write, not console.error.
    const consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const r = await deliverReports(d);
    consoleErrorSpy.mockRestore();
    stderrSpy.mockRestore();
    expect(d.recordDelivery).not.toHaveBeenCalled();
    expect(r.sent).toBe(0);
  });
  it("isolates a failing account: the second account still delivers", async () => {
    const send = vi.fn(async () => {});
    const recordDelivery = vi.fn(async () => {});
    const d = deps({
      listAccounts: async () => [
        { tenantId: "bad", accountId: "a1", label: "a1" },
        { tenantId: "good", accountId: "a2", label: "a2" },
      ],
      getWeekSnapshot: async (tenantId) => {
        if (tenantId === "bad") throw new Error("db down");
        return snap();
      },
      send,
      recordDelivery,
    });
    const consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    // The account-scope report_delivery_failure marker is a raw stream write, not console.error.
    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const r = await deliverReports(d);
    consoleErrorSpy.mockRestore();
    stderrSpy.mockRestore();
    expect(send).toHaveBeenCalledTimes(1);
    expect(recordDelivery).toHaveBeenCalledWith("good", "a2", WEEK, "email", 1);
    expect(r).toEqual({ sent: 1, skipped: 1 });
  });
});

describe("the live deps' accounts", () => {
  it("carry the label from the accounts table, not the ID", async () => {
    listForSweep.mockResolvedValue([
      { tenantId: "t", accountId: "111122223333", label: "Acme Retail", status: "active" },
    ]);
    expect(await liveDeliverDeps.listAccounts()).toEqual([
      { tenantId: "t", accountId: "111122223333", label: "Acme Retail" },
    ]);
  });
});

// #188: the RFC 8058 header must carry the POST endpoint, while the in-body footer link keeps
// pointing at the human confirmation page. They are different URLs on purpose, so pin both here:
// swapping them would either 405 every one-click, or hand a browser a bare POST route.
describe("one-click unsubscribe wiring", () => {
  it("passes the /api/unsubscribe POST endpoint to send, distinct from the in-body page link", async () => {
    const d = deps();
    await deliverReports(d);

    const [, email, listUnsubscribeUrl] = (d.send as ReturnType<typeof vi.fn>).mock.calls[0]!;
    expect(listUnsubscribeUrl).toBe("https://app/api/unsubscribe/tok");
    expect(email.html).toContain("https://app/unsubscribe/tok");
    expect(email.html).not.toContain("https://app/api/unsubscribe/tok");
  });
});

// SF-07: recipients must be resolved PER ACCOUNT, never tenant-wide, or a scoped member is
// emailed a brief for an account they cannot open in the app.
describe("per-account scope", () => {
  it("never emails a scoped member about an out-of-scope account", async () => {
    const sent: string[] = [];
    await deliverReports({
      ...deps(),
      listAccounts: async () => [
        { tenantId: "t1", accountId: "111111111111", label: "111111111111" },
        { tenantId: "t1", accountId: "222222222222", label: "222222222222" },
      ],
      listRecipients: async (_tenantId, accountId) =>
        accountId === "111111111111"
          ? [{ userId: "u2", email: "one@example.com", unsubscribeToken: "tok-2" }]
          : [{ userId: "u1", email: "all@example.com", unsubscribeToken: "tok-1" }],
      send: async (to) => {
        sent.push(to);
      },
    });

    expect(sent).toEqual(["one@example.com", "all@example.com"]);
  });
});

describe("send payload shape", () => {
  it("hands send only subject/text/html, never buildReportEmail's internal redactions count", async () => {
    // Mirrors deliver-slack.ts, which destructures { text, blocks, redactions } deliberately so
    // an internal counter never reaches the outbound payload. redactions is still used locally
    // (for the reportDeliveryRedaction ops marker below), just not handed to deps.send.
    const d = deps();
    await deliverReports(d);

    const [, email] = (d.send as ReturnType<typeof vi.fn>).mock.calls[0]!;
    expect(Object.keys(email).sort()).toEqual(["html", "subject", "text"]);
  });
});

// Customer-edition C spec 4.6 D: a customer's APP_BASE_URL carries /app, and may end in "/".
describe("links under a base with a path", () => {
  it("keeps /app and never produces //", async () => {
    const d = deps({ appBaseUrl: "https://dash.example.com/app/" });
    await deliverReports(d);
    const [, email, listUnsubscribeUrl] = (d.send as ReturnType<typeof vi.fn>).mock.calls[0]!;
    expect(listUnsubscribeUrl).toBe("https://dash.example.com/app/api/unsubscribe/tok");
    expect(email.html).toContain("https://dash.example.com/app/unsubscribe/tok");
    expect(email.text).toContain(`https://dash.example.com/app/api/reports/open?account=a&week=${WEEK}`);
    expect(email.html).not.toContain("app//");
  });
});

// Customer edition: a stack launched with ReportSenderEmail empty has no REPORT_FROM_EMAIL on its
// jobs function, and the template says reports then go to Slack only. memberships.weekly_email
// defaults to true, so without a guard every recipient of every account with this week's brief
// reached getReportSendDeps(), which throws; the failure was never recorded, so it retried every
// pass all week. The email lane stands down for the whole pass instead, with ONE info line.
describe("no sender configured (REPORT_FROM_EMAIL unset)", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  function stderrLines(spy: ReturnType<typeof vi.spyOn>): Record<string, unknown>[] {
    return spy.mock.calls.map((c: unknown[]) => JSON.parse(String(c[0]).trim()) as Record<string, unknown>);
  }

  const twoAccounts = {
    listAccounts: async () => [
      { tenantId: "t1", accountId: "111111111111", label: "111111111111" },
      { tenantId: "t1", accountId: "222222222222", label: "222222222222" },
    ],
    listRecipients: async () => [
      { userId: "u1", email: "ops@example.com", unsubscribeToken: "tok-1" },
      { userId: "u2", email: "dev@example.com", unsubscribeToken: "tok-2" },
    ],
  };

  it("attempts no email, records nothing, writes no report_delivery_failure, and logs one info line", async () => {
    const stderr = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
    const d = deps({ ...twoAccounts, emailConfigured: () => false });

    const r = await deliverReports(d);

    expect(r).toEqual({ sent: 0, skipped: 0 });
    expect(d.send).not.toHaveBeenCalled();
    expect(d.recordDelivery).not.toHaveBeenCalled();
    expect(consoleError).not.toHaveBeenCalled();
    const lines = stderrLines(stderr);
    expect(lines.filter((l) => l.opsEvent === "report_delivery_failure")).toEqual([]);
    const off = lines.filter((l) => l.opsEvent === "report_email_disabled");
    expect(off).toHaveLength(1); // one per pass, not one per account or recipient
    expect(off[0]!.level).toBe("info");
    const raw = stderr.mock.calls.map((c: unknown[]) => String(c[0])).join("");
    expect(raw).not.toContain("example.com"); // never names a recipient
    expect(raw).not.toContain("111111111111"); // nor an account
  });

  it("never loads accounts, snapshots or recipients while the lane is off", async () => {
    vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const listAccounts = vi.fn(async () => [{ tenantId: "t", accountId: "a", label: "a" }]);
    const getWeekSnapshot = vi.fn(async () => snap());
    const listRecipients = vi.fn(async () => []);
    await deliverReports(deps({ emailConfigured: () => false, listAccounts, getWeekSnapshot, listRecipients }));
    expect(listAccounts).not.toHaveBeenCalled();
    expect(getWeekSnapshot).not.toHaveBeenCalled();
    expect(listRecipients).not.toHaveBeenCalled();
  });

  it("leaves Slack delivery running as before", async () => {
    vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const post = vi.fn(async () => ({ ok: true as const }));
    const recordPost = vi.fn(async () => {});
    const slack: DeliverSlackDeps = {
      now: () => NOW.getTime(),
      sleep: async () => {},
      appBaseUrl: "https://app",
      listAccounts: async () => [{ tenantId: "t", accountId: "a", label: "a" }],
      getWeekSnapshot: async () => snap(),
      listDelivered: async () => [],
      channels: {
        list: async () => [
          {
            id: "c1", name: "n", coverage: "every", accountIds: [], revision: 1,
            lastPostedAt: null, testedAt: null, failingSince: null, lastError: null, retryAt: null,
          },
        ],
        forPost: async () => ({ url: "opaque-webhook", revision: 1 }),
        recordPost,
        recordFailure: async () => {},
      },
      post,
    };
    const [email, slackOut] = await Promise.allSettled([
      deliverReports(deps({ emailConfigured: () => false })),
      deliverSlackReports(slack),
    ]);
    expect(email.status).toBe("fulfilled");
    expect(slackOut.status).toBe("fulfilled");
    expect(post).toHaveBeenCalledTimes(1);
    expect(recordPost).toHaveBeenCalledWith(expect.objectContaining({ id: "c1", accountId: "a", week: WEEK }));
  });

  it("is today's behaviour when a sender is configured: sends, records, and says nothing about it being off", async () => {
    const stderr = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const d = deps({ emailConfigured: () => true });
    const r = await deliverReports(d);
    expect(r.sent).toBe(1);
    expect(d.send).toHaveBeenCalledTimes(1);
    expect(d.recordDelivery).toHaveBeenCalledWith("t", "a", WEEK, "email", 1);
    expect(stderrLines(stderr).filter((l) => l.opsEvent === "report_email_disabled")).toEqual([]);
  });

  it("wires the live deps to REPORT_FROM_EMAIL: unset or empty is off, set is on", () => {
    vi.stubEnv("REPORT_FROM_EMAIL", "");
    expect(liveDeliverDeps.emailConfigured?.()).toBe(false);
    vi.stubEnv("REPORT_FROM_EMAIL", "no-reply@example.com");
    expect(liveDeliverDeps.emailConfigured?.()).toBe(true);
  });

  it("with the live deps and no sender, the real sender (which throws) is never reached", async () => {
    vi.stubEnv("REPORT_FROM_EMAIL", "");
    const stderr = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
    const listAccounts = vi.fn(async () => [{ tenantId: "t", accountId: "a", label: "a" }]);
    const r = await deliverReports({ ...liveDeliverDeps, now: NOW, listAccounts });
    expect(listAccounts).not.toHaveBeenCalled();
    expect(r).toEqual({ sent: 0, skipped: 0 });
    expect(consoleError).not.toHaveBeenCalled();
    expect(stderrLines(stderr).map((l) => l.opsEvent)).toEqual(["report_email_disabled"]);
  });
});
