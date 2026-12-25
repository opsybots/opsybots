// SPDX-License-Identifier: Apache-2.0
/**
 * The two bounds nothing tested (#245): TTL expiry, and the size bound.
 *
 * Every test here drives the clock explicitly. A test that only asserts "a hit is served" proves
 * nothing about either bound: a cache with an infinite TTL and no ceiling passes it.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { createTtlCache } from "./ttl-cache";

const TTL = 10 * 60 * 1000;

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date("2026-08-06T00:00:00Z"));
});
afterEach(() => {
  vi.useRealTimers();
});

describe("TTL", () => {
  it("serves an entry inside its TTL", () => {
    const c = createTtlCache<string>({ ttlMs: TTL, max: 10 });
    c.set("k", "v");
    vi.advanceTimersByTime(TTL - 1);
    expect(c.get("k")).toBe("v");
  });

  it("does not serve an entry once the TTL has elapsed", () => {
    const c = createTtlCache<string>({ ttlMs: TTL, max: 10 });
    c.set("k", "v");
    vi.advanceTimersByTime(TTL + 1);
    expect(c.get("k")).toBeUndefined();
  });

  it("treats the exact expiry instant as expired, not as a hit", () => {
    // `expires > now`, not `>=`. Pinned because an off-by-one here is invisible in production
    // and both original call sites were written with the strict form.
    const c = createTtlCache<string>({ ttlMs: TTL, max: 10 });
    c.set("k", "v");
    vi.advanceTimersByTime(TTL);
    expect(c.get("k")).toBeUndefined();
  });

  it("drops the expired entry rather than leaving it to occupy a slot", () => {
    const c = createTtlCache<string>({ ttlMs: TTL, max: 10 });
    c.set("k", "v");
    vi.advanceTimersByTime(TTL + 1);
    c.get("k");
    expect(c.size()).toBe(0);
    expect(c.keys()).toEqual([]);
  });

  it("re-setting an expired key serves the new value on a fresh TTL", () => {
    const c = createTtlCache<string>({ ttlMs: TTL, max: 10 });
    c.set("k", "old");
    vi.advanceTimersByTime(TTL + 1);
    c.set("k", "new");
    vi.advanceTimersByTime(TTL - 1);
    expect(c.get("k")).toBe("new");
  });

  it("ages each entry from its own insertion, not from the cache's first write", () => {
    const c = createTtlCache<string>({ ttlMs: TTL, max: 10 });
    c.set("early", "a");
    vi.advanceTimersByTime(TTL - 1);
    c.set("late", "b");
    vi.advanceTimersByTime(2);
    expect(c.get("early")).toBeUndefined();
    expect(c.get("late")).toBe("b");
  });
});

describe("size bound", () => {
  it("never exceeds max, however many distinct keys are written", () => {
    const c = createTtlCache<number>({ ttlMs: TTL, max: 5 });
    for (let i = 0; i < 500; i++) c.set(`k${i}`, i);
    expect(c.size()).toBe(5);
  });

  it("evicts the oldest-inserted key first and keeps the newest", () => {
    const c = createTtlCache<number>({ ttlMs: TTL, max: 3 });
    c.set("a", 1);
    c.set("b", 2);
    c.set("c", 3);
    c.set("d", 4);
    expect(c.keys()).toEqual(["b", "c", "d"]);
    expect(c.get("a")).toBeUndefined();
    expect(c.get("d")).toBe(4);
  });

  it("keeps exactly the newest max keys after a long run of writes", () => {
    const c = createTtlCache<number>({ ttlMs: TTL, max: 2 });
    for (let i = 0; i < 10; i++) c.set(`k${i}`, i);
    expect(c.keys()).toEqual(["k8", "k9"]);
  });

  it("overwriting an existing key does not grow the map or evict a stranger", () => {
    const c = createTtlCache<number>({ ttlMs: TTL, max: 2 });
    c.set("a", 1);
    c.set("b", 2);
    c.set("b", 22);
    expect(c.size()).toBe(2);
    expect(c.get("a")).toBe(1);
    expect(c.get("b")).toBe(22);
  });

  it("is FIFO, not LRU: reading a key does not save it from eviction", () => {
    // Documented behavior, pinned so a later "let's make it an LRU" is a deliberate change with
    // a failing test to justify, not an accident. See the module comment for why FIFO is wanted.
    const c = createTtlCache<number>({ ttlMs: TTL, max: 2 });
    c.set("a", 1);
    c.set("b", 2);
    expect(c.get("a")).toBe(1); // "a" is the hot key...
    c.set("c", 3);
    expect(c.get("a")).toBeUndefined(); // ...and is still the one evicted.
    expect(c.keys()).toEqual(["b", "c"]);
  });

  it("re-setting an existing key does not refresh its eviction position either", () => {
    const c = createTtlCache<number>({ ttlMs: TTL, max: 2 });
    c.set("a", 1);
    c.set("b", 2);
    c.set("a", 11);
    c.set("c", 3);
    expect(c.get("a")).toBeUndefined();
    expect(c.keys()).toEqual(["b", "c"]);
  });
});

describe("clear", () => {
  it("empties the cache", () => {
    const c = createTtlCache<number>({ ttlMs: TTL, max: 5 });
    c.set("a", 1);
    c.clear();
    expect(c.size()).toBe(0);
    expect(c.get("a")).toBeUndefined();
  });
});

describe("independence", () => {
  it("two caches do not share storage", () => {
    const a = createTtlCache<string>({ ttlMs: TTL, max: 5 });
    const b = createTtlCache<string>({ ttlMs: TTL, max: 5 });
    a.set("k", "from-a");
    expect(b.get("k")).toBeUndefined();
  });
});
