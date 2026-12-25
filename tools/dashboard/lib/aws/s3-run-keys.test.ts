// SPDX-License-Identifier: Apache-2.0
/**
 * listRunKeys' windowed read (#184).
 *
 * Run objects never expire and their keys sort chronologically (date partitions, then a
 * time-sorted ULID), so an unwindowed listing walks the OLDEST keys first and pages through
 * every run ever written to reach the newest ones. Every caller on the render path wants only
 * the newest handful.
 *
 * The property that has to hold is "strictly no worse": a windowed read that comes back short
 * of `limit` must be discarded and redone in full, so the result is always identical to what an
 * unwindowed read would have returned. Several tests below exist only to pin that.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { AccountContext } from "./client";
import { listRunKeys, runKeyBoundary, RUN_KEY_WINDOW_DAYS } from "./s3";

const NOW = new Date("2026-08-06T00:00:00Z");
const BUCKET = "test-bucket";

/** Keys sort chronologically, so LastModified is derived from the key's own position. */
function fakeS3(objects: string[]) {
  const sorted = [...objects].sort();
  const listings: { Prefix: string; StartAfter?: string; Delimiter?: string }[] = [];

  const send = vi.fn(async (cmd: { input: Record<string, string | undefined> }) => {
    const i = cmd.input;
    const prefix = i.Prefix ?? "";
    listings.push({ Prefix: prefix, StartAfter: i.StartAfter, Delimiter: i.Delimiter });

    if (i.Delimiter === "/") {
      const set = new Set<string>();
      for (const k of sorted) {
        if (!k.startsWith(prefix)) continue;
        const seg = k.slice(prefix.length).split("/")[0];
        if (seg) set.add(`${prefix}${seg}/`);
      }
      return { CommonPrefixes: [...set].map((Prefix) => ({ Prefix })), IsTruncated: false };
    }

    let keys = sorted.filter((k) => k.startsWith(prefix));
    if (i.StartAfter) keys = keys.filter((k) => k > i.StartAfter!);
    return {
      Contents: keys.map((Key) => ({
        Key,
        Size: 10,
        LastModified: new Date(Date.UTC(2000, 0, 1) + sorted.indexOf(Key) * 86_400_000),
      })),
      IsTruncated: false,
    };
  });

  const ctx = {
    accountId: "111111111111",
    label: "t",
    region: "us-east-1",
    resourcePrefix: "test",
    bucket: BUCKET,
    clients: { s3: { send } },
  } as unknown as AccountContext;

  return { ctx, listings, send };
}

const ACCT = "agent_id=cost-watchdog/account_id=111111111111";
/** Another account's partition in the same bucket: no supported setup writes one (#540). */
const OTHER = "agent_id=cost-watchdog/account_id=222222222222";
const LEGACY = "agent_id=cost-watchdog";

function key(iso: string, ulid: string, base = ACCT): string {
  const [y, m, d] = iso.split("-");
  return `${base}/year=${y}/month=${m}/day=${d}/run_id=${ulid}.json`;
}

/** N runs, one per day, ending `endingDaysAgo` days before NOW. */
function daily(count: number, endingDaysAgo = 0, base = ACCT): string[] {
  const out: string[] = [];
  for (let i = 0; i < count; i++) {
    const t = new Date(NOW.getTime() - (endingDaysAgo + i) * 86_400_000);
    out.push(key(t.toISOString().slice(0, 10), `01K${String(1000 - i).padStart(6, "0")}`, base));
  }
  return out;
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(NOW);
});
afterEach(() => {
  vi.useRealTimers();
});

describe("runKeyBoundary", () => {
  it("zero-pads month and day and reads the date in UTC", () => {
    expect(runKeyBoundary("agent_id=a/account_id=1/", new Date("2026-03-09T00:00:00Z"))).toBe(
      "agent_id=a/account_id=1/year=2026/month=03/day=09",
    );
  });

  it("keeps the whole boundary day and drops the day before it", () => {
    // StartAfter is exclusive, so what matters is where run keys fall against this string.
    const boundary = runKeyBoundary("p/", new Date("2026-03-09T12:00:00Z"));
    expect("p/year=2026/month=03/day=09/run_id=01K.json" > boundary).toBe(true);
    expect("p/year=2026/month=03/day=08/run_id=01K.json" > boundary).toBe(false);
  });
});

describe("listRunKeys without the window (unchanged behavior)", () => {
  it("lists the whole agent prefix in one shot and never enumerates partitions", async () => {
    const { ctx, listings } = fakeS3(daily(5));
    const keys = await listRunKeys("cost-watchdog", 200, ctx);

    expect(keys).toHaveLength(5);
    expect(listings).toEqual([
      { Prefix: "agent_id=cost-watchdog/", StartAfter: undefined, Delimiter: undefined },
    ]);
  });

  it("returns newest first and applies the limit", async () => {
    const { ctx } = fakeS3(daily(5));
    const keys = await listRunKeys("cost-watchdog", 2, ctx);

    expect(keys).toHaveLength(2);
    expect(keys[0]!.key).toBe(key("2026-08-06", "01K001000"));
    expect(keys[1]!.key).toBe(key("2026-08-05", "01K000999"));
  });

  // #540. A connection reaches its bucket, but the partitions inside it came from the bucket's
  // contents, so another account's runs there would have shown under this account. The runs page,
  // a run's detail and the findings drawer all read this unwindowed listing.
  it("returns only the connected account's own runs and the pre-multi-account layout", async () => {
    const { ctx } = fakeS3([...daily(3, 10), ...daily(3, 20, LEGACY), ...daily(3, 0, OTHER)]);
    const keys = await listRunKeys("cost-watchdog", 200, ctx);

    expect(keys).toHaveLength(6);
    expect(new Set(keys.map((k) => k.account_id))).toEqual(new Set(["111111111111", null]));
  });

  it("drops another account's runs BEFORE applying the limit, so they cannot crowd out its own", async () => {
    // The other account's three runs are the newest in the bucket.
    const { ctx } = fakeS3([...daily(3, 10), ...daily(3, 0, OTHER)]);
    const keys = await listRunKeys("cost-watchdog", 3, ctx);

    expect(keys.map((k) => k.account_id)).toEqual(["111111111111", "111111111111", "111111111111"]);
  });

  it("with no connected account (the ambient context), still returns every partition", async () => {
    const { ctx } = fakeS3([...daily(3), ...daily(3, 0, OTHER)]);
    const keys = await listRunKeys("cost-watchdog", 200, { ...ctx, accountId: null });

    expect(keys).toHaveLength(6);
  });
});

describe("listRunKeys with the window", () => {
  it("skips history older than the window instead of paging through it", async () => {
    // Two years of daily runs. The window covers the newest ~400 of them.
    const { ctx, listings } = fakeS3(daily(730));
    const keys = await listRunKeys("cost-watchdog", 15, ctx, { window: true });

    expect(keys).toHaveLength(15);
    expect(keys[0]!.key).toBe(key("2026-08-06", "01K001000"));

    const windowed = listings.find((l) => l.StartAfter !== undefined);
    expect(windowed?.StartAfter).toBe(
      runKeyBoundary(`${ACCT}/`, new Date(NOW.getTime() - RUN_KEY_WINDOW_DAYS * 86_400_000)),
    );
    // The whole point: no unbounded listing of the agent prefix happened.
    expect(listings.some((l) => l.Prefix === "agent_id=cost-watchdog/" && !l.Delimiter)).toBe(false);
  });

  it("falls back to the full listing when the window holds fewer runs than asked for", async () => {
    // Dense two years ago, silent since. The window is empty, but the caller asked for 15 and
    // the account really does have them, so hiding them would drop a region from the dashboard.
    const { ctx, listings } = fakeS3(daily(40, 700));
    const keys = await listRunKeys("cost-watchdog", 15, ctx, { window: true });

    expect(keys).toHaveLength(15);
    expect(listings.some((l) => l.Prefix === "agent_id=cost-watchdog/" && !l.Delimiter)).toBe(true);
  });

  it("returns exactly what an unwindowed read would, on a history that straddles the boundary", async () => {
    const objects = [...daily(5), ...daily(5, 700)];
    const windowed = await listRunKeys("cost-watchdog", 15, fakeS3(objects).ctx, { window: true });
    const full = await listRunKeys("cost-watchdog", 15, fakeS3(objects).ctx);

    expect(windowed.map((k) => k.key)).toEqual(full.map((k) => k.key));
  });

  it("does not fall back when the window exactly satisfies the limit", async () => {
    const { ctx, listings } = fakeS3(daily(15));
    const keys = await listRunKeys("cost-watchdog", 15, ctx, { window: true });

    expect(keys).toHaveLength(15);
    expect(listings.some((l) => l.Prefix === "agent_id=cost-watchdog/" && !l.Delimiter)).toBe(false);
  });

  // The agent id reaches this from a page's address, and an id that spells out a partition used to make
  // that partition look like the agent's own.
  it("ignores another account's runs whatever the agent id says", async () => {
    const { ctx } = fakeS3(daily(20, 0, OTHER));
    const sneaky = OTHER.slice("agent_id=".length);
    expect(await listRunKeys(sneaky, 15, ctx, { window: true })).toEqual([]);
  });

  // #540, and the reverse of what this test once pinned ("a bucket holding two scanned accounts
  // loses neither"). A connection reads its own account's runs; a partition no connection accounts
  // for is ignored, and never even listed.
  it("reads only the connected account's own partition, never another account's", async () => {
    const { ctx, listings } = fakeS3([...daily(5), ...daily(5, 0, OTHER)]);
    const keys = await listRunKeys("cost-watchdog", 10, ctx, { window: true });

    // Five own runs is short of the limit, so this also drives the full-listing fallback.
    expect(keys).toHaveLength(5);
    expect(new Set(keys.map((k) => k.account_id))).toEqual(new Set(["111111111111"]));
    expect(listings.some((l) => l.Prefix.startsWith(`${OTHER}/`))).toBe(false);
  });

  it("keeps the pre-multi-account layout beside the account's own partition", async () => {
    const { ctx } = fakeS3([...daily(5), ...daily(5, 5, LEGACY)]);
    const keys = await listRunKeys("cost-watchdog", 10, ctx, { window: true });

    expect(keys).toHaveLength(10);
    expect(new Set(keys.map((k) => k.account_id))).toEqual(new Set(["111111111111", null]));
  });

  it("with no connected account (the ambient context), still merges every partition", async () => {
    const { ctx } = fakeS3([...daily(5), ...daily(5, 0, OTHER)]);
    const keys = await listRunKeys("cost-watchdog", 10, { ...ctx, accountId: null }, { window: true });

    expect(keys).toHaveLength(10);
    expect(new Set(keys.map((k) => k.account_id))).toEqual(new Set(["111111111111", "222222222222"]));
  });

  it("handles the pre-multi-account layout, where the agent prefix IS the partition", async () => {
    const legacy = "agent_id=cost-watchdog";
    const { ctx, listings } = fakeS3(daily(20, 0, legacy));
    const keys = await listRunKeys("cost-watchdog", 15, ctx, { window: true });

    expect(keys).toHaveLength(15);
    expect(keys[0]!.account_id).toBeNull();
    expect(listings.find((l) => l.StartAfter !== undefined)?.StartAfter).toBe(
      runKeyBoundary(
        "agent_id=cost-watchdog/",
        new Date(NOW.getTime() - RUN_KEY_WINDOW_DAYS * 86_400_000),
      ),
    );
  });

  it("wraps a listing failure in AwsAccessError, same as the unwindowed path", async () => {
    const { ctx } = fakeS3([]);
    vi.mocked(ctx.clients.s3.send).mockRejectedValue(
      Object.assign(new Error("nope"), { name: "AccessDenied" }),
    );

    await expect(listRunKeys("cost-watchdog", 15, ctx, { window: true })).rejects.toMatchObject({
      name: "AwsAccessError",
      code: "AccessDenied",
      resource: `s3://${BUCKET}/agent_id=cost-watchdog/`,
    });
  });
});
