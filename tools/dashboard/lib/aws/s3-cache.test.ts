// SPDX-License-Identifier: Apache-2.0
/**
 * The cache between the dashboard and S3 (#184).
 *
 * Two halves matter here and each has its own failure mode. The caching itself is a performance
 * property, so its tests count calls to the underlying reader rather than asserting a value came
 * back. The BYPASS rules are a correctness property: a context that reads with different
 * credentials, or reads no S3 at all, must never share an entry, and getting that wrong is a
 * cross-tenant bug rather than a slow page.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

vi.mock("@/lib/aws/s3", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/aws/s3")>()),
  listAgentIds: vi.fn(),
  listRunKeys: vi.fn(),
  fetchRunHeaders: vi.fn(),
}));

import { listAgentIds, listRunKeys, fetchRunHeaders } from "@/lib/aws/s3";
import { emptySource } from "./source";
import type { AccountContext } from "./client";
import type { RunHeader } from "@/lib/schema/findings";
import {
  cachedListAgentIds,
  cachedListRunKeys,
  cachedFetchRunHeaders,
  __resetS3Cache,
  LISTING_TTL_MS,
  RUN_HEADER_TTL_MS,
  RUN_HEADER_MAX,
} from "./s3-cache";

function ctxWith(over: Partial<AccountContext> = {}): AccountContext {
  return {
    accountId: "111111111111",
    label: "t",
    region: "us-east-1",
    resourcePrefix: "test",
    bucket: "shared-bucket",
    clients: {} as never,
    cacheScope: "scope-a",
    ...over,
  };
}

function header(run_id: string, region = "us-east-1"): RunHeader {
  return {
    schema_version: "1.0",
    agent_id: "cost-watchdog",
    agent_version: "1.0.0",
    run_id,
    run_started_at: "2026-08-06T00:00:00Z",
    run_completed_at: "2026-08-06T00:05:00Z",
    run_status: "success",
    scope: { aws_account_id: "111111111111", aws_region: region, environment: "prod" },
    summary: {
      findings_count: 0,
      severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      headline: "ok",
    },
    metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 1 },
  } as unknown as RunHeader;
}

/** Answer one header per requested key, so a positional zip is verifiable. */
function headersForKeys() {
  vi.mocked(fetchRunHeaders).mockImplementation(async (keys: string[]) =>
    keys.map((k) => header(`run-${k}`)),
  );
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date("2026-08-06T00:00:00Z"));
  __resetS3Cache();
  vi.mocked(listAgentIds).mockReset().mockResolvedValue(["cost-watchdog"]);
  vi.mocked(listRunKeys).mockReset().mockResolvedValue([]);
  vi.mocked(fetchRunHeaders).mockReset();
  headersForKeys();
});
afterEach(() => {
  vi.useRealTimers();
});

describe("caching", () => {
  it("reads agent ids once for repeated calls in the same scope", async () => {
    await cachedListAgentIds(ctxWith());
    await cachedListAgentIds(ctxWith());
    expect(listAgentIds).toHaveBeenCalledTimes(1);
  });

  it("re-reads agent ids once the listing TTL elapses, so a newly-scanned agent appears", async () => {
    await cachedListAgentIds(ctxWith());
    vi.advanceTimersByTime(LISTING_TTL_MS + 1);
    await cachedListAgentIds(ctxWith());
    expect(listAgentIds).toHaveBeenCalledTimes(2);
  });

  it("caches run key listings per (agent, limit, window), since each yields a different list", async () => {
    await cachedListRunKeys("cost-watchdog", 15, ctxWith(), { window: true });
    await cachedListRunKeys("cost-watchdog", 15, ctxWith(), { window: true });
    expect(listRunKeys).toHaveBeenCalledTimes(1);

    await cachedListRunKeys("cost-watchdog", 200, ctxWith(), { window: true });
    await cachedListRunKeys("cost-watchdog", 15, ctxWith(), { window: false });
    await cachedListRunKeys("iam-auditor", 15, ctxWith(), { window: true });
    expect(listRunKeys).toHaveBeenCalledTimes(4);
  });

  it("passes the window option through rather than quietly dropping it", async () => {
    const ctx = ctxWith();
    await cachedListRunKeys("cost-watchdog", 15, ctx, { window: true });
    expect(listRunKeys).toHaveBeenCalledWith("cost-watchdog", 15, ctx, { window: true });
  });

  it("caches run headers per key, so an overlapping batch fetches only what is new", async () => {
    const ctx = ctxWith();
    await cachedFetchRunHeaders(["a", "b"], ctx);
    await cachedFetchRunHeaders(["b", "c"], ctx);

    expect(vi.mocked(fetchRunHeaders).mock.calls.map((c) => c[0])).toEqual([
      ["a", "b"],
      ["c"],
    ]);
  });

  it("returns headers in the caller's key order when hits and misses are interleaved", async () => {
    const ctx = ctxWith();
    await cachedFetchRunHeaders(["b"], ctx);
    const out = await cachedFetchRunHeaders(["a", "b", "c"], ctx);

    expect(out.map((h) => h.run_id)).toEqual(["run-a", "run-b", "run-c"]);
  });

  it("re-reads a header once its TTL elapses", async () => {
    const ctx = ctxWith();
    await cachedFetchRunHeaders(["a"], ctx);
    vi.advanceTimersByTime(RUN_HEADER_TTL_MS + 1);
    await cachedFetchRunHeaders(["a"], ctx);
    expect(fetchRunHeaders).toHaveBeenCalledTimes(2);
  });

  it("bounds the header cache, so a long-running process cannot grow it without limit", async () => {
    const ctx = ctxWith();
    const many = Array.from({ length: RUN_HEADER_MAX }, (_, i) => `k${i}`);
    await cachedFetchRunHeaders(many, ctx);
    vi.mocked(fetchRunHeaders).mockClear();

    // One more key evicts the oldest, which is then a miss again.
    await cachedFetchRunHeaders(["overflow"], ctx);
    await cachedFetchRunHeaders(["k0"], ctx);
    expect(vi.mocked(fetchRunHeaders).mock.calls.map((c) => c[0])).toEqual([["overflow"], ["k0"]]);
  });

  it("does not cache a failure, so a throttle is not a sticky empty listing", async () => {
    vi.mocked(listAgentIds).mockRejectedValueOnce(new Error("Throttling"));
    await expect(cachedListAgentIds(ctxWith())).rejects.toThrow("Throttling");

    vi.mocked(listAgentIds).mockResolvedValueOnce(["cost-watchdog"]);
    await expect(cachedListAgentIds(ctxWith())).resolves.toEqual(["cost-watchdog"]);
  });
});

describe("scope isolation", () => {
  it("does not share entries between two identities reading the SAME bucket", async () => {
    // The live shape: connected_accounts is unique on (tenant_id, account_id), so two tenants
    // can connect the same AWS account, resolve to the same bucket, and read it under different
    // assumed roles. Keying on the bucket alone would serve one tenant's read to the other.
    const a = ctxWith({ cacheScope: "scope-a" });
    const b = ctxWith({ cacheScope: "scope-b" });

    await cachedListAgentIds(a);
    await cachedListAgentIds(b);
    expect(listAgentIds).toHaveBeenCalledTimes(2);

    await cachedFetchRunHeaders(["k"], a);
    await cachedFetchRunHeaders(["k"], b);
    expect(fetchRunHeaders).toHaveBeenCalledTimes(2);
  });
});

describe("bypass (fail-closed)", () => {
  it("never caches a context that declares no cacheScope", async () => {
    const anon = ctxWith({ cacheScope: undefined });
    await cachedListAgentIds(anon);
    await cachedListAgentIds(anon);
    await cachedFetchRunHeaders(["k"], anon);
    await cachedFetchRunHeaders(["k"], anon);

    expect(listAgentIds).toHaveBeenCalledTimes(2);
    expect(fetchRunHeaders).toHaveBeenCalledTimes(2);
  });

  it("never caches a source-backed context, which touches no S3 at all", async () => {
    // The empty context for a tenant with no connected accounts takes this branch. It also
    // carries a bucket name, which is exactly why the bucket is not the key.
    const empty = ctxWith({ source: emptySource(), cacheScope: "scope-a" });
    await cachedListAgentIds(empty);
    await cachedListAgentIds(empty);

    expect(listAgentIds).toHaveBeenCalledTimes(2);
  });

  it("still returns the right answer on the bypass path", async () => {
    const anon = ctxWith({ cacheScope: undefined });
    await expect(cachedListAgentIds(anon)).resolves.toEqual(["cost-watchdog"]);
    await expect(cachedFetchRunHeaders(["a"], anon)).resolves.toMatchObject([{ run_id: "run-a" }]);
  });
});
