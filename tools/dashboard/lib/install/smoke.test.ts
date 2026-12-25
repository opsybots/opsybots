// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { SMOKE_INTERVAL_MS, waitForHealthy } from "./smoke";

// The shape undici (Node's fetch) throws: a bare TypeError whose real reason is on .cause.
const fetchFailed = (cause?: unknown) => Object.assign(new TypeError("fetch failed"), cause === undefined ? {} : { cause });
const enotfound = () => fetchFailed(Object.assign(new Error("getaddrinfo ENOTFOUND x"), { code: "ENOTFOUND" }));

function clock() {
  let t = 0;
  return { now: () => t, sleep: async (ms: number) => void (t += ms) };
}

describe("waitForHealthy (install package spec 4.6, Install step 1)", () => {
  it("passes on the first 200", async () => {
    const c = clock();
    const fetch = vi.fn(async () => ({ status: 200 }));
    expect(await waitForHealthy("https://x/app/api/health", { fetch, ...c })).toEqual({ ok: true });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("keeps asking while a new deployment propagates, then passes", async () => {
    const c = clock();
    const fetch = vi
      .fn()
      .mockRejectedValueOnce(enotfound())
      .mockResolvedValueOnce({ status: 403 })
      .mockResolvedValueOnce({ status: 200 });
    expect(await waitForHealthy("https://x/app/api/health", { fetch, ...c })).toEqual({ ok: true });
    expect(c.now()).toBe(2 * SMOKE_INTERVAL_MS);
  });

  it("gives up after five minutes with the last answer", async () => {
    const c = clock();
    const fetch = vi.fn(async () => ({ status: 503 }));
    expect(await waitForHealthy("https://x/app/api/health", { fetch, ...c })).toEqual({ ok: false, last: "HTTP 503" });
    expect(c.now()).toBeLessThanOrEqual(300_000);
    expect(fetch.mock.calls.length).toBeGreaterThan(20);
  });

  it("names the network failure's cause, which Node's fetch keeps off the error itself", async () => {
    const c = clock();
    const fetch = vi.fn(async () => Promise.reject(enotfound()));
    expect(await waitForHealthy("https://x/app/api/health", { fetch, ...c })).toEqual({
      ok: false,
      last: "TypeError: fetch failed (getaddrinfo ENOTFOUND x)",
    });
  });

  it("falls back to the cause's code when its message is empty, and omits a missing cause", async () => {
    // Node 20+ reports a refused connection to several addresses as an AggregateError with no message.
    const refused = fetchFailed(Object.assign(new AggregateError([], ""), { code: "ECONNREFUSED" }));
    expect(await waitForHealthy("https://x/app/api/health", { fetch: async () => Promise.reject(refused), ...clock() })).toEqual({
      ok: false,
      last: "TypeError: fetch failed (ECONNREFUSED)",
    });
    expect(await waitForHealthy("https://x/app/api/health", { fetch: async () => Promise.reject(fetchFailed()), ...clock() })).toEqual({
      ok: false,
      last: "TypeError: fetch failed",
    });
  });

  it("never follows a redirect: a redirect to the sign-in page is not health", async () => {
    const c = clock();
    const fetch = vi.fn(async (_url: string, _init: { signal: AbortSignal; redirect: "manual" }) => ({ status: 200 }));
    await waitForHealthy("https://x/app/api/health", { fetch, ...c });
    expect(fetch.mock.calls[0]![1].redirect).toBe("manual");
  });
});
