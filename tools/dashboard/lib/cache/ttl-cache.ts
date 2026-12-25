// SPDX-License-Identifier: Apache-2.0
/**
 * One process-scoped, time-bounded, size-bounded memo, shared by every cache in this codebase.
 *
 * There were three hand-rolled copies of "Map + expiry stamp + evict the first key" (the KMS
 * decrypt memo, the assumed-role context memo, and the S3 read cache), each with its own
 * subtly different eviction line and none of them tested for either bound (#245). Three copies
 * of a rule is a drift generator, and the two originals hold the most security-adjacent values
 * in the app (decrypted ExternalIds; live AWS credential providers), so the bound going wrong
 * quietly is exactly the failure that matters.
 *
 * NOT an LRU, on purpose. `Map.set` on an existing key does not move it, so a key that keeps
 * being read and re-set still ages out in insertion order. That is a hit-rate quirk rather than
 * a correctness problem, and making it an LRU would mean a hot key could pin a decrypted secret
 * in memory indefinitely, which is a worse property for these particular values than a
 * predictable ceiling on how long anything lives.
 *
 * Errors are never stored, because only the caller can distinguish a value from a failure: every
 * caller reads through `get`, does its own I/O on a miss, and calls `set` only after that
 * succeeds. A throttle therefore never becomes a sticky failure for the length of the TTL.
 */

export interface TtlCache<V> {
  /** The value, or undefined if absent or expired. An expired entry is dropped on read. */
  get(key: string): V | undefined;
  set(key: string, value: V): void;
  /** Test seam, and the reset hook each call site re-exports. */
  clear(): void;
  /** Test seam: lets a test assert what is (and is not) in a key without reading values. */
  keys(): string[];
  size(): number;
}

export function createTtlCache<V>(opts: { ttlMs: number; max: number }): TtlCache<V> {
  const { ttlMs, max } = opts;
  const entries = new Map<string, { value: V; expires: number }>();

  return {
    get(key) {
      const hit = entries.get(key);
      if (!hit) return undefined;
      // Strictly greater: an entry read at the exact instant it expires is expired. Dropped
      // rather than just skipped, so a stale entry cannot hold a slot against the size bound
      // for a cache whose keys are never read again (the S3 one, whose keys are run ids).
      if (hit.expires > Date.now()) return hit.value;
      entries.delete(key);
      return undefined;
    },

    set(key, value) {
      // Skipped when the key is already present: overwriting does not grow the map, so evicting
      // a stranger to make room for a key that needs none is pure hit-rate loss.
      //
      // The loop cannot iterate more than once through this API, since every growing write
      // evicts before it adds, so the map can never start a `set` above the ceiling. It is
      // written as a loop anyway so that the ceiling stays an invariant rather than a property
      // of the single caller, but no test can distinguish it from an `if` and none pretends to.
      if (!entries.has(key)) {
        while (entries.size >= max) {
          const oldest = entries.keys().next().value;
          if (oldest === undefined) break;
          entries.delete(oldest);
        }
      }
      entries.set(key, { value, expires: Date.now() + ttlMs });
    },

    clear() {
      entries.clear();
    },

    keys() {
      return [...entries.keys()];
    },

    size() {
      return entries.size;
    },
  };
}
