// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DrizzleQueryError } from "drizzle-orm";
import { parseReleaseIndex, releaseIndexUrl, type ReleaseIndex } from "@/lib/updates/release-index";
import { INDEX_TIMEOUT_MS, MAX_INDEX_BYTES, runUpdateCheck, type UpdateCheckClientDeps } from "./client";

const HERE = dirname(fileURLToPath(import.meta.url));
const REGION = "us-east-1";
const NOW = new Date("2026-10-19T12:00:00.000Z");
const INDEX_URL = releaseIndexUrl(REGION);
const INDEX_TEXT = readFileSync(join(HERE, "../updates/test/index-v0.42.0.json"), "utf8");

afterEach(() => {
  vi.restoreAllMocks();
});

interface Call {
  url: string;
  init: RequestInit | undefined;
}
type Handler = () => Response | Promise<Response>;

const indexOk: Handler = () => new Response(INDEX_TEXT, { status: 200 });

/** A fetch that records every call and answers the index URL only. */
function fakeFetch(handler: Handler) {
  const calls: Call[] = [];
  const fn = vi.fn(async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    calls.push({ url, init });
    if (url === INDEX_URL) return handler();
    throw new Error(`unexpected fetch to ${url}`);
  });
  return { fetch: fn as unknown as typeof fetch, calls };
}

function setup({ handler = indexOk, ...over }: Partial<UpdateCheckClientDeps> & { handler?: Handler } = {}) {
  const f = fakeFetch(handler);
  const store = {
    writeIndex: vi.fn(async (_index: ReleaseIndex, _at: Date) => {}),
    writeError: vi.fn(async (_error: string | null, _at: Date) => {}),
  };
  const deps: UpdateCheckClientDeps = { fetch: f.fetch, now: () => NOW, region: REGION, store, ...over };
  return { deps, f, store };
}

describe("the index read (check-in and updates spec 4.3, step 1)", () => {
  it("reads the install's own region with no headers, no redirects and a 5 second timeout", async () => {
    const timeout = vi.spyOn(AbortSignal, "timeout");
    const t = setup();
    await runUpdateCheck(t.deps);
    const call = t.f.calls[0]!;
    expect(call.url).toBe(releaseIndexUrl("us-east-1"));
    // No `headers` key at all: no authorization, no cookie, no custom User-Agent.
    expect(call.init).not.toHaveProperty("headers");
    expect(call.init).not.toHaveProperty("body");
    expect(call.init).not.toHaveProperty("credentials");
    expect(call.init?.method ?? "GET").toBe("GET");
    expect(call.init?.redirect).toBe("error");
    expect(call.init?.signal).toBeInstanceOf(AbortSignal);
    expect(timeout).toHaveBeenCalledWith(INDEX_TIMEOUT_MS);
    expect(INDEX_TIMEOUT_MS).toBe(5_000);
  });

  it("reads the region it is given", async () => {
    const t = setup({ region: "eu-central-1" });
    // The helper's fake only answers the us-east-1 URL, so this read fails; the URL is what is checked.
    await runUpdateCheck(t.deps);
    expect(t.f.calls[0]!.url).toBe("https://opsybots-artifacts-eu-central-1.s3.eu-central-1.amazonaws.com/releases/index.json");
  });

  it("stores a valid index, parsed, with the time of the work", async () => {
    const t = setup();
    const out = await runUpdateCheck(t.deps);
    expect(out.index).toBe("ok");
    expect(t.store.writeIndex).toHaveBeenCalledTimes(1);
    expect(t.store.writeIndex).toHaveBeenCalledWith(parseReleaseIndex(JSON.parse(INDEX_TEXT)), NOW);
  });

  it("an index that is not the format is invalid, writes nothing and keeps the stored copy", async () => {
    const t = setup({ handler: () => new Response(JSON.stringify({ schema: 2 }), { status: 200 }) });
    const out = await runUpdateCheck(t.deps);
    expect(out.index).toBe("invalid");
    expect(out.error).toBe("index:invalid");
    expect(t.store.writeIndex).not.toHaveBeenCalled();
    expect(t.store.writeError).toHaveBeenCalledWith("index:invalid", NOW);
  });

  it("a body that is not JSON is invalid", async () => {
    const t = setup({ handler: () => new Response("<html>nope</html>", { status: 200 }) });
    const out = await runUpdateCheck(t.deps);
    expect(out.index).toBe("invalid");
    expect(out.error).toBe("index:invalid");
    expect(t.store.writeIndex).not.toHaveBeenCalled();
  });

  it("refuses a body over 256 KiB as too large, without parsing it", async () => {
    // A valid index padded past the limit: parsed, it would be accepted, so a pass proves it was not parsed.
    const padded = INDEX_TEXT + " ".repeat(MAX_INDEX_BYTES + 1 - Buffer.byteLength(INDEX_TEXT));
    const t = setup({ handler: () => new Response(padded, { status: 200 }) });
    const out = await runUpdateCheck(t.deps);
    expect(MAX_INDEX_BYTES).toBe(256 * 1024);
    expect(out.index).toBe("invalid");
    expect(out.error).toBe("index:too-large");
    expect(t.store.writeIndex).not.toHaveBeenCalled();
    expect(t.store.writeError).toHaveBeenCalledWith("index:too-large", NOW);
  });

  it("accepts a body of exactly 256 KiB", async () => {
    const padded = INDEX_TEXT + " ".repeat(MAX_INDEX_BYTES - Buffer.byteLength(INDEX_TEXT));
    expect(Buffer.byteLength(padded)).toBe(MAX_INDEX_BYTES);
    const t = setup({ handler: () => new Response(padded, { status: 200 }) });
    const out = await runUpdateCheck(t.deps);
    expect(out.index).toBe("ok");
    expect(t.store.writeIndex).toHaveBeenCalledTimes(1);
  });

  it("counts bytes, not characters", async () => {
    // Each "é" is two bytes, so this is under the limit in characters and over it in bytes.
    const body = "é".repeat(MAX_INDEX_BYTES / 2 + 1);
    expect(body.length).toBeLessThan(MAX_INDEX_BYTES);
    const t = setup({ handler: () => new Response(body, { status: 200 }) });
    expect((await runUpdateCheck(t.deps)).error).toBe("index:too-large");
  });

  it("refuses on a declared content-length over the limit without reading the body", async () => {
    let pulled = false;
    // A high-water mark of 0, so the stream calls `pull` only when something reads it.
    const body = new ReadableStream<Uint8Array>(
      {
        pull() {
          pulled = true;
        },
      },
      { highWaterMark: 0 },
    );
    const t = setup({
      handler: () => new Response(body, { status: 200, headers: { "content-length": String(MAX_INDEX_BYTES + 1) } }),
    });
    const out = await runUpdateCheck(t.deps);
    expect(out.error).toBe("index:too-large");
    expect(pulled).toBe(false);
  });

  it("stops reading a body that never ends once it passes the limit", async () => {
    let pulls = 0;
    let cancelled = false;
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulls += 1;
        // The body is endless only up to 64 chunks (4 MiB). A reader that never stops reaches this
        // and gets an error instead of looping, so a regression fails here and does not hang the run.
        if (pulls > 64) {
          controller.error(new Error("the reader never stopped at the limit"));
          return;
        }
        controller.enqueue(new Uint8Array(64 * 1024));
      },
      cancel() {
        cancelled = true;
      },
    });
    const t = setup({ handler: () => new Response(body, { status: 200 }) });
    const out = await runUpdateCheck(t.deps);
    expect(out.error).toBe("index:too-large");
    expect(cancelled).toBe(true);
    // 256 KiB is four 64 KiB chunks; the reader buffers a few more at most, never the endless rest.
    expect(pulls).toBeLessThan(16);
  });

  it.each([403, 404, 500, 503])("a %i is a failed read named by its status", async (status) => {
    const t = setup({ handler: () => new Response("no", { status }) });
    const out = await runUpdateCheck(t.deps);
    expect(out.index).toBe("failed");
    expect(out.error).toBe(`index:http-${status}`);
    expect(t.store.writeIndex).not.toHaveBeenCalled();
  });

  it("names a network failure by the error's name, never its message", async () => {
    const t = setup({
      handler: () => {
        throw new TypeError("connect ECONNREFUSED 10.0.0.1:443 secret-bearing-detail");
      },
    });
    const out = await runUpdateCheck(t.deps);
    expect(out.index).toBe("failed");
    expect(out.error).toBe("index:TypeError");
    expect(out.error).not.toContain("secret");
  });

  it("names a timeout `timeout`, whether the runtime calls it TimeoutError or AbortError", async () => {
    for (const name of ["TimeoutError", "AbortError"]) {
      const t = setup({
        handler: () => {
          throw new DOMException("took too long", name);
        },
      });
      const out = await runUpdateCheck(t.deps);
      expect(out.index).toBe("failed");
      expect(out.error).toBe("index:timeout");
    }
  });

  it("a body that stalls and times out while being read is a timeout too", async () => {
    const body = new ReadableStream<Uint8Array>(
      {
        pull() {
          throw new DOMException("took too long", "TimeoutError");
        },
      },
      { highWaterMark: 0 },
    );
    const t = setup({ handler: () => new Response(body, { status: 200 }) });
    expect((await runUpdateCheck(t.deps)).error).toBe("index:timeout");
  });
});

describe("a run makes one request and nothing else (open-source v2.0.0 design, section 2)", () => {
  it("downloads the public index of the install's region, and calls no other address", async () => {
    const t = setup();
    expect(await runUpdateCheck(t.deps)).toEqual({ index: "ok", error: null });
    expect(t.f.calls.map((c) => c.url)).toEqual([INDEX_URL]);
  });

  it("makes no second request when the download fails", async () => {
    const t = setup({ handler: () => new Response("down", { status: 503 }) });
    expect(await runUpdateCheck(t.deps)).toEqual({ index: "failed", error: "index:http-503" });
    expect(t.f.calls).toHaveLength(1);
  });
});

describe("a clean run clears the stored error (ruling R9)", () => {
  it("clears exactly once, after the index write", async () => {
    const order: string[] = [];
    const t = setup();
    t.store.writeIndex.mockImplementation(async () => {
      order.push("writeIndex");
    });
    t.store.writeError.mockImplementation(async (error: string | null) => {
      order.push(`writeError(${error})`);
    });
    expect(await runUpdateCheck(t.deps)).toEqual({ index: "ok", error: null });
    expect(order).toEqual(["writeIndex", "writeError(null)"]);
  });

  it("a run that failed and then a clean one: the second clears what the first stored", async () => {
    const stored: { lastError: string | null } = { lastError: null };
    const keep = async (error: string | null) => {
      stored.lastError = error;
    };
    const t = setup({ handler: () => new Response("no", { status: 403 }) });
    t.store.writeError.mockImplementation(keep);
    await runUpdateCheck(t.deps);
    expect(stored.lastError).toBe("index:http-403");

    const recovered = setup();
    recovered.store.writeError.mockImplementation(keep);
    await runUpdateCheck(recovered.deps);
    expect(stored.lastError).toBeNull();
    expect(recovered.store.writeError).toHaveBeenCalledTimes(1);
  });

  it.each<[string, Handler, string]>([
    ["an index read that failed", () => new Response("down", { status: 503 }), "index:http-503"],
    ["an index that is not valid", () => new Response("{}", { status: 200 }), "index:invalid"],
  ])("a run with %s records its error and never clears", async (_name, handler, error) => {
    const t = setup({ handler });
    await runUpdateCheck(t.deps);
    expect(t.store.writeError.mock.calls).toEqual([[error, NOW]]);
  });

  it("a clear that cannot be written is named in the error and leaves the status alone", async () => {
    const t = setup();
    t.store.writeError.mockRejectedValue(Object.assign(new Error("could not serialize access"), { name: "DatabaseError" }));
    expect(await runUpdateCheck(t.deps)).toEqual({ index: "ok", error: "store:DatabaseError" });
    expect(t.store.writeError).toHaveBeenCalledTimes(1);
  });
});

describe("runUpdateCheck never rejects", () => {
  it("a store write that throws is named store:<name>, and the run still resolves", async () => {
    const t = setup();
    t.store.writeIndex.mockRejectedValue(Object.assign(new Error("could not serialize access"), { name: "DatabaseError" }));
    expect(await runUpdateCheck(t.deps)).toEqual({ index: "failed", error: "store:DatabaseError" });
    expect(t.store.writeError).toHaveBeenCalledWith("store:DatabaseError", NOW);
  });

  it("an error record that cannot be written is named after the error it could not record", async () => {
    const t = setup({ handler: () => new Response("no", { status: 403 }) });
    t.store.writeError.mockRejectedValue(new TypeError("down"));
    expect(await runUpdateCheck(t.deps)).toEqual({ index: "failed", error: "index:http-403; store:TypeError" });
  });

  it("names the same store failure once when both writes hit it", async () => {
    const t = setup();
    t.store.writeIndex.mockRejectedValue(new TypeError("down"));
    t.store.writeError.mockRejectedValue(new TypeError("down"));
    expect(await runUpdateCheck(t.deps)).toEqual({ index: "failed", error: "store:TypeError" });
  });

  describe("a write that lost a DSQL conflict (SQLSTATE 40001) is store:conflict, not an outage", () => {
    // drizzle wraps the driver's error, whose `code` is the SQLSTATE, in a DrizzleQueryError's
    // `cause`; the wrapper's own name is the generic "Error" an outage also has.
    const sqlstate = (code: string) => Object.assign(new Error("could not serialize access"), { code });
    const wrapped = (code: string) => new DrizzleQueryError("insert into release_check ...", [], sqlstate(code));

    it.each([
      ["a wrapped 40001", wrapped("40001"), "store:conflict"],
      ["a bare driver 40001", sqlstate("40001"), "store:conflict"],
      ["any other database error", wrapped("57P01"), "store:Error"],
    ])("names %s", async (_name, thrown, error) => {
      const t = setup();
      t.store.writeIndex.mockRejectedValue(thrown);
      expect(await runUpdateCheck(t.deps)).toEqual({ index: "failed", error });
      expect(t.store.writeError).toHaveBeenCalledWith(error, NOW);
    });

    it("names a clear that lost the conflict store:conflict", async () => {
      const t = setup();
      t.store.writeError.mockRejectedValue(wrapped("40001"));
      expect(await runUpdateCheck(t.deps)).toEqual({ index: "ok", error: "store:conflict" });
    });
  });

  it("a failure in its own plumbing resolves to a failed outcome", async () => {
    const t = setup({
      now: () => {
        throw new RangeError("clock");
      },
    });
    expect(await runUpdateCheck(t.deps)).toEqual({ index: "failed", error: "run:RangeError" });
  });
});

describe("module hygiene", () => {
  const code = (file: string) =>
    readFileSync(join(HERE, file), "utf8")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/.*$/gm, "");

  it("client.ts imports nothing from next/*: the jobs bundle reaches them", () => {
    expect(code("client.ts")).not.toMatch(/from\s+["']next(\/|["'])/);
  });
});
