// SPDX-License-Identifier: Apache-2.0
import "server-only";
import type { makeReleaseCheckRepo } from "@/lib/updates/release-check-repo";
import { parseReleaseIndex, releaseIndexUrl, type ReleaseIndex } from "@/lib/updates/release-index";

/**
 * THE DAILY UPDATE CHECK'S CLIENT (the open-source v2.0.0 design, section 2). One run reads the
 * regional release index, a public file, and stores it with the outcome. That download is the only
 * request it makes: it carries no credentials and nothing that names the install. `lib/jobs` calls
 * it from the jobs pass and Check now calls it from the web function, so it imports nothing from
 * `next/*`, and the network call and every effect are injected.
 *
 * **It never rejects.** Every failure is caught and becomes a short string naming the step and the
 * error's NAME, never its message, which can carry a URL. The strings are:
 *
 *   index:http-<status>   the index read answered something other than 200
 *   index:too-large       the index body passed 256 KiB (read bounded, never parsed)
 *   index:invalid         the body was not JSON, or not the index format this build reads
 *   index:timeout         the read took longer than 5 s
 *   index:<ErrorName>     any other throw (a network failure, a refused redirect)
 *   store:conflict        a write to the release_check row lost a concurrent write (SQLSTATE 40001)
 *   store:<ErrorName>     a write to the release_check row threw anything else
 *   run:<ErrorName>       the client's own plumbing threw (a bug)
 *
 * A timeout is `timeout` whatever the runtime calls it: Node names an `AbortSignal.timeout` abort
 * `TimeoutError` and a manual abort `AbortError`, and nothing here aborts by hand, so either name
 * means the same thing to the operator reading the stored error.
 *
 * The two writes are awaited in turn, never together: the index and the error are columns of one
 * row, and on DSQL a single statement that loses a concurrent write fails with SQLSTATE 40001 and is
 * not retried.
 */

export const INDEX_TIMEOUT_MS = 5_000;
/** The index is a few KiB today. 256 KiB is far past any honest one and bounds what a bad one costs. */
export const MAX_INDEX_BYTES = 256 * 1024;

export interface UpdateCheckClientDeps {
  fetch: typeof fetch;
  now(): Date;
  /** The install's own region: the index is read from that region's public bucket. */
  region: string;
  store: Pick<ReturnType<typeof makeReleaseCheckRepo>, "writeIndex" | "writeError">;
}

export interface UpdateCheckOutcome {
  /**
   * "invalid" is a read that arrived but was not an index this build accepts; "failed" is a read that
   * did not complete or was not stored; "off" is no read at all, because checks are turned off (the
   * caller's, `checkAndReadAccounts`: this client never answers it).
   */
  index: "ok" | "invalid" | "failed" | "off";
  /** What went wrong, by name, joined with "; "; null when nothing did. */
  error: string | null;
}

/** An error's name when it is a plain identifier, never its message. */
function nameOf(e: unknown): string {
  if (typeof e !== "object" || e === null) return "unknown";
  const name = (e as { name?: unknown }).name;
  return typeof name === "string" && /^[A-Za-z][A-Za-z0-9_.$-]{0,63}$/.test(name) ? name : "Error";
}

/** What a thrown error is called in a stored string: `timeout` for either of Node's two abort names. */
function thrownName(e: unknown): string {
  const name = nameOf(e);
  return name === "TimeoutError" || name === "AbortError" ? "timeout" : name;
}

/** Releases the connection of a response whose body is not going to be read. */
async function discard(res: Response): Promise<void> {
  await res.body?.cancel().catch(() => undefined);
}

/**
 * The response body as text, or null when it passes `limit` bytes. The bound holds without
 * trusting the server: a declared Content-Length over it is refused without reading, and an
 * undeclared or understated length is counted as the chunks arrive, so a body that never ends is
 * cancelled at the limit rather than buffered.
 */
async function readBounded(res: Response, limit: number): Promise<string | null> {
  const declared = Number(res.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > limit) {
    await discard(res);
    return null;
  }
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  return new TextDecoder().decode(Buffer.concat(chunks));
}

/** SQLSTATE for a serialization failure: Aurora DSQL's optimistic-concurrency conflict. */
const SERIALIZATION_FAILURE = "40001";

/**
 * Did a write lose a concurrent write? node-postgres puts the SQLSTATE on `code`, and drizzle wraps
 * the driver's error in a DrizzleQueryError, whose name is the plain "Error" an outage has too, and
 * keeps it as `cause` (the rule `lib/tenancy/job-lock.ts` follows).
 */
function isConflict(e: unknown): boolean {
  const err = e as { code?: unknown; cause?: { code?: unknown } } | null;
  return err?.code === SERIALIZATION_FAILURE || err?.cause?.code === SERIALIZATION_FAILURE;
}

/**
 * Runs a store write; the error string it failed with, or null. A lost conflict is `store:conflict`,
 * so the accepted race (a single statement is not retried) reads apart from a database outage.
 */
async function guarded(write: () => Promise<void>): Promise<string | null> {
  try {
    await write();
    return null;
  } catch (e) {
    return isConflict(e) ? "store:conflict" : `store:${nameOf(e)}`;
  }
}

interface IndexStep {
  status: UpdateCheckOutcome["index"];
  error: string | null;
}

/** The regional index, with no credentials and no identifying header, stored only when valid. */
async function readIndex(deps: UpdateCheckClientDeps, at: Date): Promise<IndexStep> {
  const failed = (error: string): IndexStep => ({ status: "failed", error });
  const invalid = (error: string): IndexStep => ({ status: "invalid", error });
  try {
    // No `headers`: nothing here may identify the install, and the request carries no credentials.
    // A redirect is refused so the read cannot be sent somewhere the bucket did not name.
    const res = await deps.fetch(releaseIndexUrl(deps.region), {
      redirect: "error",
      signal: AbortSignal.timeout(INDEX_TIMEOUT_MS),
    });
    if (res.status !== 200) {
      await discard(res);
      return failed(`index:http-${res.status}`);
    }
    const text = await readBounded(res, MAX_INDEX_BYTES);
    if (text === null) return invalid("index:too-large");
    let json: unknown;
    try {
      json = JSON.parse(text);
    } catch {
      return invalid("index:invalid");
    }
    const index: ReleaseIndex | null = parseReleaseIndex(json);
    if (!index) return invalid("index:invalid");
    const stored = await guarded(() => deps.store.writeIndex(index, at));
    return stored ? failed(stored) : { status: "ok", error: null };
  } catch (e) {
    return failed(`index:${thrownName(e)}`);
  }
}

/**
 * One run: the index, then one write of the error column, with this run's error or null to clear the
 * last run's. Resolves with what happened; never rejects. The clock is read once and every write is
 * stamped with it.
 */
export async function runUpdateCheck(deps: UpdateCheckClientDeps): Promise<UpdateCheckOutcome> {
  try {
    const at = deps.now();
    const { status, error } = await readIndex(deps, at);
    const unwritten = await guarded(() => deps.store.writeError(error, at));
    // The caller still learns of the failure to record the failure, unless it already has. The
    // status stays as the read left it: a clear that failed does not make a good run bad.
    if (unwritten === null || unwritten === error) return { index: status, error };
    return { index: status, error: error === null ? unwritten : `${error}; ${unwritten}` };
  } catch (e) {
    return { index: "failed", error: `run:${thrownName(e)}` };
  }
}
