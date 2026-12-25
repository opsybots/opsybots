// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { asc } from "drizzle-orm";
import { revalidatePath } from "next/cache";
import { makeTestDb } from "@/lib/tenancy/test/db";
import {
  auditEvents,
  connectedAccounts,
  jobLeases,
  slackDestinationAccounts,
  slackDestinations,
  tenants,
  users,
} from "@/lib/tenancy/schema";
import type { TenancyDb } from "@/lib/tenancy/db";
import { makeSlackChannelsRepo } from "@/lib/tenancy/slack-channels-repo";
import { buildActivityView, categoryOf } from "@/lib/audit/activity-view";
import { makeAuditRepo, type AuditEvent } from "@/lib/audit/audit-repo";
import type { SlackPostResult } from "@/lib/slack/post";
import type { Role } from "@/lib/auth/roles";
import { slackChannelNameFor } from "@/lib/slack/channels-view";

// The channel repository, the lease, the gate and the audit repository are the real ones, on a
// PGlite database. Faked: the session, next/cache, the membership gate, the source IP, KMS and the post.
const h = vi.hoisted(() => ({
  db: null as unknown,
  session: null as unknown,
  kmsDown: false,
  auditDown: false,
  requireTenantAccess: vi.fn(async () => {}),
  postToSlack: vi.fn(),
}));

const ONE_IN_AN_ERROR = vi.hoisted(() => "https://hooks.slack.com/services/example/one");

vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));
vi.mock("@/lib/entitlement/guard", () => ({ requireTenantAccess: h.requireTenantAccess }));
vi.mock("@/lib/tenancy/current-tenant", () => ({ resolveTenant: async () => h.session }));
vi.mock("@/lib/audit/context", () => ({ currentSourceIp: async () => "192.0.2.1" }));
vi.mock("@/lib/slack/post", () => ({ postToSlack: h.postToSlack }));
vi.mock("@/lib/tenancy/db", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/tenancy/db")>()),
  getDb: () => h.db,
}));
vi.mock("@/lib/audit/audit-repo", async (importOriginal) => {
  const real = await importOriginal<typeof import("@/lib/audit/audit-repo")>();
  return {
    ...real,
    getAuditRepo: () => {
      const repo = real.getAuditRepo();
      if (!h.auditDown) return repo;
      return {
        ...repo,
        record: async () => {
          throw new Error(`audit unavailable ${ONE_IN_AN_ERROR}`);
        },
      };
    },
  };
});
vi.mock("@/lib/tenancy/crypto", () => {
  const flip = (b: Buffer) => Buffer.from(b.map((x) => x ^ 0xff));
  return {
    kmsCrypto: {
      encrypt: async (s: string) => {
        if (h.kmsDown) throw new Error("kms unavailable");
        return flip(Buffer.from(s, "utf8"));
      },
      decrypt: async (b: Buffer) => flip(Buffer.from(b)).toString("utf8"),
    },
  };
});

import {
  removeSlackChannel,
  saveSlackChannel,
  testSlackChannel,
  type SaveSlackChannelInput,
} from "./actions";

const ONE = "https://hooks.slack.com/services/example/one";
const TWO = "https://hooks.slack.com/services/example/two";
const A = "111111111111";
const B = "222222222222";
const THEIRS = "333333333333";
const MISSING = "00000000-0000-4000-8000-000000000000";
const PAGE = "/settings/notifications";

const MALFORMED = "That didn't work. Reload the page and try again.";
const NO_NAME = "Give this channel a name.";
const LONG_NAME = "Use 80 characters or fewer for the name.";
const BAD_URL = "Enter a Slack incoming webhook URL. It starts with https://hooks.slack.com/services/.";
const NO_ACCOUNT = "Choose at least one account.";
const STALE = "This channel changed since you opened it. Reload to see it.";
const GONE = "That channel no longer exists.";

let db: TenancyDb;
let tid: string;
let otherTid: string;
let theirChannel: string;
let logs: ReturnType<typeof vi.spyOn>[];

const accountNo = (i: number) => String(400000000000 + i);

async function addAccounts(tenantId: string, ids: string[]) {
  await db.insert(connectedAccounts).values(
    ids.map((accountId) => ({
      tenantId,
      accountId,
      label: `acct ${accountId}`,
      roleArn: `arn:aws:iam::${accountId}:role/r`,
      externalIdCipher: Buffer.from("x"),
      region: "us-east-1",
      resourcePrefix: "opsybots",
      status: "active",
    })),
  );
}

async function signIn(role: Role, tenantId = tid) {
  const [u] = await db
    .insert(users)
    .values({ cognitoSub: `${role}-${Math.random()}`, email: `${role}${Math.random()}@example.com` })
    .returning();
  h.session = { tenantId, userId: u!.id, email: `${role}@example.com`, role };
}

const repo = () =>
  makeSlackChannelsRepo({
    db,
    crypto: {
      encrypt: async (s) => Buffer.from(Buffer.from(s, "utf8").map((x) => x ^ 0xff)),
      decrypt: async (b) => Buffer.from(Buffer.from(b).map((x) => x ^ 0xff)).toString("utf8"),
    },
  });

beforeEach(async () => {
  vi.clearAllMocks();
  h.requireTenantAccess.mockReset();
  h.kmsDown = false;
  h.auditDown = false;
  h.postToSlack.mockResolvedValue({ ok: true } satisfies SlackPostResult);
  db = await makeTestDb();
  h.db = db;
  const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
  const [o] = await db.insert(tenants).values({ name: "Other" }).returning();
  tid = t!.id;
  otherTid = o!.id;
  await addAccounts(tid, [A, B]);
  await addAccounts(otherTid, [THEIRS]);
  const theirs = await repo().create(otherTid, {
    name: "Theirs",
    coverage: "selected",
    accountIds: [THEIRS],
    url: TWO,
  });
  if (!theirs.ok) throw new Error("setup");
  theirChannel = theirs.id;
  await signIn("admin");
  logs = (["log", "info", "warn", "error", "debug"] as const).map((m) =>
    vi.spyOn(console, m).mockImplementation(() => {}),
  );
});

afterEach(() => {
  // Nothing is logged by any of the three, so no URL can reach a log line.
  for (const spy of logs) {
    expect(spy).not.toHaveBeenCalled();
    spy.mockRestore();
  }
});

const input = (over: Partial<SaveSlackChannelInput> = {}): SaveSlackChannelInput => ({
  name: "Ops",
  url: ONE,
  coverage: "selected",
  accountIds: [A],
  ...over,
});

const events = async () =>
  db.select().from(auditEvents).orderBy(asc(auditEvents.createdAt), asc(auditEvents.id));

/** Everything an action could have written. */
async function stored() {
  return {
    channels: await db.select().from(slackDestinations).orderBy(asc(slackDestinations.id)),
    ticks: await db.select().from(slackDestinationAccounts).orderBy(asc(slackDestinationAccounts.id)),
    events: await events(),
    leases: await db.select().from(jobLeases),
  };
}

const mine = () => repo().list(tid);

async function add(over: Partial<SaveSlackChannelInput> = {}) {
  expect(await saveSlackChannel(input(over))).toEqual({ ok: true });
  const c = (await mine()).find((x) => x.name === (over.name ?? "Ops").trim())!;
  await db.delete(auditEvents);
  vi.mocked(revalidatePath).mockClear();
  return c.id;
}

async function refused(run: () => Promise<unknown>, message: string) {
  const before = await stored();
  expect(await run()).toEqual({ ok: false, message });
  expect(await stored()).toEqual(before);
  expect(h.postToSlack).not.toHaveBeenCalled();
  expect(revalidatePath).not.toHaveBeenCalled();
}

describe("gates", () => {
  const calls = {
    add: () => saveSlackChannel(input({ name: "New", url: `${ONE}-new` })),
    change: (id: string) => saveSlackChannel(input({ id, revision: 1, name: "Renamed" })),
    remove: (id: string) => removeSlackChannel(id),
    test: (id: string) => testSlackChannel(id),
  };

  it.each(["viewer", "editor"] as const)("refuses a %s on each action", async (role) => {
    const id = await add();
    await signIn(role);
    const before = await stored();
    for (const call of Object.values(calls)) {
      expect(await call(id)).toEqual({ ok: false, message: "Admins only." });
    }
    const after = await stored();
    expect({ ...after, events: [] }).toEqual(before);
    expect(h.postToSlack).not.toHaveBeenCalled();
    expect(revalidatePath).not.toHaveBeenCalled();
    // Save and remove are recorded as denied; a test message is not.
    expect(after.events.map((e) => [e.action, e.outcome, e.targetType, e.targetId, e.detail])).toEqual(
      expect.arrayContaining([
        ["slack_channel.added", "denied", null, null, {}],
        ["slack_channel.changed", "denied", null, null, {}],
        ["slack_channel.removed", "denied", null, null, {}],
      ]),
    );
    expect(after.events).toHaveLength(3);
  });

  it("runs the membership gate first on each action", async () => {
    const id = await add();
    await signIn("viewer");
    h.requireTenantAccess.mockRejectedValue(new Error("outsider"));
    const before = await stored();
    for (const call of Object.values(calls)) {
      await expect(call(id)).rejects.toThrow("outsider");
    }
    expect(await stored()).toEqual(before);
    expect(h.postToSlack).not.toHaveBeenCalled();
  });
});

describe("saveSlackChannel", () => {
  it.each<[string, unknown]>([
    ["nothing", undefined],
    ["null", null],
    ["a string", "Ops"],
    ["an empty object", {}],
    ["an id that is no uuid", input({ id: "1", revision: 1 })],
    ["an id without a revision", input({ id: MISSING })],
    ["a revision without an id", input({ revision: 1 })],
    ["revision 0", input({ id: MISSING, revision: 0 })],
    ["a fraction for a revision", input({ id: MISSING, revision: 1.5 })],
    ["a revision too big to store", input({ id: MISSING, revision: 2 ** 31 })],
    ["a name that is no string", { ...input(), name: 7 }],
    ["a url that is no string", { ...input(), url: 7 }],
    ["an unknown coverage", { ...input(), coverage: "all" }],
    ["no account list", { ...input(), accountIds: undefined }],
    ["an account id of 11 digits", input({ accountIds: ["11111111111"] })],
    ["an account id that is no number", input({ accountIds: ["abcdefghijkl"] })],
    ["1001 account ids", input({ accountIds: Array.from({ length: 1001 }, () => A) })],
  ])("refuses %s", async (_label, bad) => {
    await refused(() => saveSlackChannel(bad as SaveSlackChannelInput), MALFORMED);
  });

  it("takes 1000 account ids", async () => {
    const accountIds = Array.from({ length: 1000 }, () => A);
    expect(await saveSlackChannel(input({ accountIds }))).toEqual({ ok: true });
  });

  it("refuses an empty name, and one over 80 characters", async () => {
    await refused(() => saveSlackChannel(input({ name: "   " })), NO_NAME);
    await refused(() => saveSlackChannel(input({ name: "x".repeat(81) })), LONG_NAME);
    await refused(() => saveSlackChannel(input({ name: "\u{1F600}".repeat(81) })), LONG_NAME);
  });

  it.each([
    ONE,
    "hooks.slack.com",
    "Ops HOOKS.Slack.com/services/example/one",
    `${ONE}/${"x".repeat(80)}`,
  ])("refuses the name %j, which holds a webhook URL", async (name) => {
    await refused(
      () => saveSlackChannel(input({ name })),
      "That's a webhook URL. Give this channel a name.",
    );
  });

  it.each(["\u0000", "\t", "\n", "\r", "\u001b", "\u001f", "\u007f"])(
    "refuses a name holding %j",
    async (c) => {
      await refused(() => saveSlackChannel(input({ name: `Ops${c}team` })), MALFORMED);
      await refused(() => saveSlackChannel(input({ name: `Ops${c}` })), MALFORMED);
    },
  );

  it("accepts the name the one-field form makes from a label holding a tab", async () => {
    const name = slackChannelNameFor("Acme\t\r\nRetail\u0000");
    expect(await saveSlackChannel(input({ name }))).toEqual({ ok: true });
    expect((await mine())[0]!.name).toBe("Acme Retail");
  });

  it("counts the name in code points and trims it first", async () => {
    const name = "\u{1F600}".repeat(80);
    expect(await saveSlackChannel(input({ name: `  ${name}  ` }))).toEqual({ ok: true });
    expect((await mine())[0]!.name).toBe(name);
  });

  it.each([
    "",
    "  ",
    "http://hooks.slack.com/services/example/one",
    "https://example.com/services/example/one",
    "https://hooks.slack.com/triggers/example",
  ])("refuses adding with the URL %j", async (url) => {
    await refused(() => saveSlackChannel(input({ url })), BAD_URL);
  });

  it("refuses adding with no URL at all, and replacing with a bad one", async () => {
    await refused(() => saveSlackChannel(input({ url: undefined })), BAD_URL);
    const id = await add();
    await refused(
      () => saveSlackChannel(input({ id, revision: 1, url: "https://example.com/x" })),
      BAD_URL,
    );
  });

  it("refuses a name another channel has, ignoring case, showing it as stored", async () => {
    await add({ name: "Acme" });
    await refused(
      () => saveSlackChannel(input({ name: "  aCME ", url: `${ONE}-2` })),
      'There is already a channel called "Acme".',
    );
  });

  it("lets a channel keep or recase its own name, and use another tenant's name and URL", async () => {
    const id = await add({ name: "Acme" });
    expect(await saveSlackChannel(input({ id, revision: 1, name: "ACME", url: ONE }))).toEqual({
      ok: true,
    });
    expect(await saveSlackChannel(input({ name: "Theirs", url: TWO }))).toEqual({ ok: true });
  });

  it("refuses a URL another channel uses, under another spelling too", async () => {
    await add({ name: "Acme" });
    await refused(
      () => saveSlackChannel(input({ name: "New", url: ` https://HOOKS.slack.com/services/example/one ` })),
      '"Acme" already uses that webhook URL.',
    );
  });

  it("gives one channel when the same add is sent twice", async () => {
    await add();
    await refused(() => saveSlackChannel(input()), '"Ops" already uses that webhook URL.');
    expect(await mine()).toHaveLength(1);
  });

  it("refuses 'selected' with no account, or with only accounts it does not own", async () => {
    await refused(() => saveSlackChannel(input({ accountIds: [] })), NO_ACCOUNT);
    await refused(() => saveSlackChannel(input({ accountIds: [THEIRS] })), NO_ACCOUNT);
    const id = await add();
    await refused(
      () => saveSlackChannel(input({ id, revision: 1, url: "", accountIds: [THEIRS] })),
      NO_ACCOUNT,
    );
  });

  it("checks the name, then the URL, then the accounts, then the URL's use, then the name's", async () => {
    await add({ name: "Acme" });
    await refused(() => saveSlackChannel(input({ name: "", url: "x", accountIds: [] })), NO_NAME);
    await refused(() => saveSlackChannel(input({ name: "Acme", url: "x", accountIds: [] })), BAD_URL);
    await refused(() => saveSlackChannel(input({ name: "Acme", accountIds: [] })), NO_ACCOUNT);
    await refused(
      () => saveSlackChannel(input({ name: "Acme" })),
      '"Acme" already uses that webhook URL.',
    );
  });

  it("refuses a stale revision, and an unknown or another tenant's channel", async () => {
    const id = await add();
    expect(await saveSlackChannel(input({ id, revision: 1, url: "" }))).toEqual({ ok: true });
    await db.delete(auditEvents);
    vi.mocked(revalidatePath).mockClear();
    await refused(() => saveSlackChannel(input({ id, revision: 1, url: "" })), STALE);
    await refused(() => saveSlackChannel(input({ id: MISSING, revision: 1, name: "Else", url: "" })), GONE);
    await refused(
      () => saveSlackChannel(input({ id: theirChannel, revision: 1, name: "Else", url: `${ONE}-x` })),
      GONE,
    );
  });

  it("adds a channel for the session's tenant and revalidates the page", async () => {
    expect(await saveSlackChannel(input({ name: " Ops " }))).toEqual({ ok: true });
    expect(await mine()).toMatchObject([{ name: "Ops", coverage: "selected", accountIds: [A] }]);
    expect(await repo().list(otherTid)).toHaveLength(1);
    expect(revalidatePath).toHaveBeenCalledWith(PAGE);
  });

  it("keeps the saved URL when it is left blank while editing", async () => {
    const id = await add();
    expect(await saveSlackChannel(input({ id, revision: 1, url: "  " }))).toEqual({ ok: true });
    expect(await repo().forTest(tid, id)).toEqual({ url: ONE, revision: 2 });
    expect(revalidatePath).toHaveBeenCalledWith(PAGE);
  });

  it("throws a KMS error, writing nothing", async () => {
    h.kmsDown = true;
    const before = await stored();
    await expect(saveSlackChannel(input())).rejects.toThrow("kms unavailable");
    expect(await stored()).toEqual(before);
  });
});

describe("removeSlackChannel", () => {
  it.each<[string, unknown]>([
    ["nothing", undefined],
    ["a string that is no uuid", "1"],
    ["an object", { id: MISSING }],
  ])("refuses %s", async (_label, bad) => {
    await refused(() => removeSlackChannel(bad as string), MALFORMED);
  });

  it("removes the channel and revalidates the page", async () => {
    const id = await add();
    expect(await removeSlackChannel(id)).toEqual({ ok: true });
    expect(await mine()).toEqual([]);
    expect(revalidatePath).toHaveBeenCalledWith(PAGE);
  });

  it("answers 'no longer exists' for an unknown or another tenant's channel", async () => {
    await refused(() => removeSlackChannel(MISSING), GONE);
    await refused(() => removeSlackChannel(theirChannel), GONE);
  });
});

describe("testSlackChannel", () => {
  const BUSY = "Slack is busy. Try again in a minute.";
  const JUST_SENT = "A test was just sent. Try again in a few seconds.";
  const row = async (id: string) => (await stored()).channels.find((c) => c.id === id)!;

  it.each<[string, unknown]>([
    ["nothing", undefined],
    ["a string that is no uuid", "1"],
    ["an object", { id: MISSING }],
  ])("refuses %s", async (_label, bad) => {
    await refused(() => testSlackChannel(bad as string), MALFORMED);
  });

  it("neither posts nor takes a lease for an unknown or another tenant's channel", async () => {
    await refused(() => testSlackChannel(MISSING), GONE);
    await refused(() => testSlackChannel(theirChannel), GONE);
  });

  it("posts the test text with no blocks and records a test that works", async () => {
    const id = await add();
    await repo().recordFailure({
      tenantId: tid,
      id,
      revision: 1,
      error: "http_500",
      retryAt: null,
      at: new Date(),
    });
    expect(await testSlackChannel(id)).toEqual({
      ok: true,
      message: "Sent. Check the channel in Slack.",
    });
    expect(h.postToSlack.mock.calls).toEqual([
      [ONE, { text: "OpsyBots test message. Weekly briefs will arrive in this channel." }],
    ]);
    expect(await row(id)).toMatchObject({ failingSince: null, lastError: null, retryAt: null });
    expect((await row(id)).testedAt).toBeInstanceOf(Date);
    expect(revalidatePath).toHaveBeenCalledWith(PAGE);
    expect(await events()).toEqual([]);
  });

  it.each([
    ["channel", "no_service", true, "Slack says this webhook no longer exists. Make a new one in Slack, then replace the URL."],
    ["message", "invalid_payload", false, "Slack refused the last message. We'll try again."],
  ] as const)("records a %s failure", async (kind, error, waits, message) => {
    const id = await add();
    h.postToSlack.mockResolvedValue({ ok: false, kind, error });
    const start = Date.now();
    expect(await testSlackChannel(id)).toEqual({ ok: false, message });
    const after = await row(id);
    expect(after).toMatchObject({ lastError: error, testedAt: null });
    expect(after.failingSince!.getTime()).toBeGreaterThanOrEqual(start);
    if (waits) {
      expect(after.retryAt!.getTime()).toBeGreaterThanOrEqual(start + 60 * 60_000);
      expect(after.retryAt!.getTime()).toBeLessThanOrEqual(Date.now() + 60 * 60_000);
    } else {
      expect(after.retryAt).toBeNull();
    }
    expect(revalidatePath).toHaveBeenCalledWith(PAGE);
  });

  // Nothing retries a test, so a mark here would stay until the next brief or test.
  it.each(["a working", "an already failing"])(
    "changes nothing for %s channel when Slack doesn't answer",
    async (state) => {
      const id = await add();
      if (state === "an already failing") {
        await repo().recordFailure({
          tenantId: tid,
          id,
          revision: 1,
          error: "no_service",
          retryAt: new Date(Date.now() + 60 * 60_000),
          at: new Date(),
        });
      }
      h.postToSlack.mockResolvedValue({ ok: false, kind: "temporary", error: "timeout" });
      const before = await row(id);
      expect(await testSlackChannel(id)).toEqual({
        ok: false,
        message: "Slack didn't answer. Try again in a minute.",
      });
      expect(await row(id)).toEqual(before);
      expect(revalidatePath).not.toHaveBeenCalled();
    },
  );

  it("records nothing on the channel for a 429", async () => {
    const id = await add();
    h.postToSlack.mockResolvedValue({ ok: false, kind: "rate-limited" });
    const before = await row(id);
    expect(await testSlackChannel(id)).toEqual({ ok: false, message: BUSY });
    expect(await row(id)).toEqual(before);
    expect(revalidatePath).not.toHaveBeenCalled();
  });

  it("records nothing for a URL that was replaced while the post was in flight", async () => {
    const id = await add();
    h.postToSlack.mockImplementation(async () => {
      await repo().update(tid, id, 1, { name: "Ops", coverage: "selected", accountIds: [A], url: TWO });
      return { ok: false, kind: "channel", error: "no_service" };
    });
    await testSlackChannel(id);
    expect(await row(id)).toMatchObject({ failingSince: null, lastError: null });
  });

  it("refuses a second test within 10 seconds, for that channel only", async () => {
    const id = await add();
    const second = await add({ name: "Second", url: TWO });
    await testSlackChannel(id);
    expect(await testSlackChannel(id)).toEqual({ ok: false, message: JUST_SENT });
    expect(h.postToSlack).toHaveBeenCalledTimes(1);
    expect(await testSlackChannel(second)).toMatchObject({ ok: true });

    const lease = (await db.select().from(jobLeases)).find((l) => l.name === `slack-test:${id}`)!;
    expect(lease.expiresAt.getTime() - lease.acquiredAt.getTime()).toBe(10_000);
  });
});

describe("activity log", () => {
  const only = async () => {
    const rows = await events();
    expect(rows).toHaveLength(1);
    // Never the URL, in any column.
    expect(JSON.stringify(rows)).not.toContain("hooks.slack.com");
    return rows[0]!;
  };
  const summaries = async () =>
    buildActivityView(await makeAuditRepo({ db }).listForTenantWithAuth(tid, { limit: 10 }), {
      limit: 10,
      scope: "operator",
    }).rows.map((r) => r.summary);

  it("records an add, with its target", async () => {
    await saveSlackChannel(input({ accountIds: [B, A] }));
    const e = await only();
    const id = (await mine())[0]!.id;
    expect(e).toMatchObject({
      tenantId: tid,
      action: "slack_channel.added",
      outcome: "success",
      targetType: "slack_channel",
      targetId: id,
      targetLabel: "Ops",
      sourceIp: "192.0.2.1",
    });
    expect(e.detail).toEqual({ name: "Ops", coverage: "selected", accountsAdded: [A, B] });
    expect(await summaries()).toEqual(["admin@example.com added the Slack channel Ops"]);
  });

  it("records an add of an 'every account' channel with no lists", async () => {
    await saveSlackChannel(input({ coverage: "every" }));
    expect((await only()).detail).toEqual({ name: "Ops", coverage: "every" });
  });

  it("records what a change added, removed and replaced", async () => {
    const id = await add();
    await saveSlackChannel(input({ id, revision: 1, name: "New", url: TWO, accountIds: [B] }));
    const e = await only();
    expect(e).toMatchObject({ action: "slack_channel.changed", targetId: id, targetLabel: "New" });
    expect(e.detail).toEqual({
      name: "New",
      coverage: "selected",
      accountsAdded: [B],
      accountsRemoved: [A],
      urlChanged: true,
    });
    expect(await summaries()).toEqual(["admin@example.com changed the Slack channel New"]);
  });

  it("leaves out empty lists and an unchanged URL", async () => {
    const id = await add();
    await saveSlackChannel(input({ id, revision: 1, url: "" }));
    expect((await only()).detail).toEqual({ name: "Ops", coverage: "selected" });
  });

  it("says nothing was removed when a channel widens to every account", async () => {
    const id = await add({ accountIds: [A, B] });
    await saveSlackChannel(input({ id, revision: 1, url: "", coverage: "every" }));
    expect((await only()).detail).toEqual({
      name: "Ops",
      coverage: "every",
      previousCoverage: "selected",
    });
  });

  it("records that a channel stopped getting every account's brief", async () => {
    const id = await add({ coverage: "every" });
    await saveSlackChannel(input({ id, revision: 1, url: "", accountIds: [A] }));
    expect((await only()).detail).toEqual({
      name: "Ops",
      coverage: "selected",
      previousCoverage: "every",
      accountsAdded: [A],
    });
  });

  it("records no previous coverage for a rename", async () => {
    const id = await add({ coverage: "every" });
    await saveSlackChannel(input({ id, revision: 1, url: "", name: "New", coverage: "every" }));
    expect((await only()).detail).toEqual({ name: "New", coverage: "every" });
  });

  it("records a removal with the accounts it covered", async () => {
    const id = await add({ accountIds: [B, A] });
    await removeSlackChannel(id);
    const e = await only();
    expect(e).toMatchObject({
      action: "slack_channel.removed",
      outcome: "success",
      targetType: "slack_channel",
      targetId: id,
      targetLabel: "Ops",
    });
    expect(e.detail).toEqual({ name: "Ops", coverage: "selected", accountsRemoved: [A, B] });
    expect(await summaries()).toEqual(["admin@example.com removed the Slack channel Ops"]);
  });

  it.each(["save", "remove"] as const)(
    "answers ok and marks the hole when the audit write fails after a %s",
    async (which) => {
      const id = await add();
      const stderr = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
      h.auditDown = true;
      const run =
        which === "save"
          ? () => saveSlackChannel(input({ id, revision: 1, url: "", name: "New" }))
          : () => removeSlackChannel(id);
      expect(await run()).toEqual({ ok: true });
      const markers = stderr.mock.calls.map((c) => JSON.parse(String(c[0])) as unknown);
      stderr.mockRestore();
      expect(markers).toEqual([
        expect.objectContaining({
          opsEvent: "audit_write_failed",
          action: which === "save" ? "slack_channel.changed" : "slack_channel.removed",
          error: "Error",
        }),
      ]);
      expect(JSON.stringify(markers)).not.toContain("hooks.slack.com");
      expect((await mine()).map((c) => c.name)).toEqual(which === "save" ? ["New"] : []);
    },
  );

  it("records nothing for a test", async () => {
    const id = await add();
    await testSlackChannel(id);
    expect(await events()).toEqual([]);
  });

  it("lists up to 200 changed accounts and counts more than that", async () => {
    const many = Array.from({ length: 201 }, (_, i) => accountNo(i));
    await addAccounts(tid, many);
    const name = "\u{1F600}".repeat(80);

    await saveSlackChannel(input({ name, accountIds: many.slice(0, 200) }));
    expect((await only()).detail).toEqual({
      name,
      coverage: "selected",
      accountsAdded: many.slice(0, 200),
    });
    const id = (await mine())[0]!.id;
    await db.delete(auditEvents);

    // 100 removed and 1 added is still short enough to list.
    await saveSlackChannel(input({ id, revision: 1, name, url: TWO, accountIds: many.slice(100) }));
    expect((await only()).detail).toEqual({
      name,
      coverage: "selected",
      accountsAdded: [many[200]],
      accountsRemoved: many.slice(0, 100),
      urlChanged: true,
    });
    await db.delete(auditEvents);

    await saveSlackChannel(input({ id, revision: 2, name, url: "", accountIds: [A, ...many] }));
    await db.delete(auditEvents);
    await removeSlackChannel(id);
    expect((await only()).detail).toEqual({
      name,
      coverage: "selected",
      accountsRemovedCount: 202,
    });
  });

  it("counts a change of more than 200 accounts in all", async () => {
    const many = Array.from({ length: 201 }, (_, i) => accountNo(i));
    await addAccounts(tid, many);
    const id = await add({ accountIds: many.slice(0, 101) });
    await saveSlackChannel(input({ id, revision: 1, url: TWO, accountIds: many.slice(101) }));
    expect((await only()).detail).toEqual({
      name: "Ops",
      coverage: "selected",
      accountsAddedCount: 100,
      accountsRemovedCount: 101,
      urlChanged: true,
    });
  });

  it("stays in the Access category", () => {
    for (const a of ["added", "changed", "removed"]) {
      expect(categoryOf(`slack_channel.${a}`)).toBe("access");
    }
  });

  it("words a denied attempt, which has no target", () => {
    for (const a of ["added", "changed", "removed"]) {
      const event = {
        id: MISSING,
        createdAt: new Date(),
        actorEmail: "v@example.com",
        action: `slack_channel.${a}`,
        outcome: "denied",
        detail: {},
      } as unknown as AuditEvent;
      expect(buildActivityView([event], { limit: 1, scope: "tenant" }).rows[0]!.summary).toBe(
        "v@example.com tried to change a Slack channel (was denied)",
      );
    }
  });
});
