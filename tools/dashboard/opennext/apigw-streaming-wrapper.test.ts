// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { PassThrough, Writable } from "node:stream";
import { finished } from "node:stream/promises";
import zlib from "node:zlib";
import wrapper, { SECURITY_HEADERS, acceptsGzip, addVary, eligibleForGzip, isCompressible, type Prelude } from "./apigw-streaming-wrapper";

/** The Lambda response stream, recording what API Gateway would receive. */
class FakeResponseStream extends Writable {
  chunks: Buffer[] = [];
  contentTypeCalls: string[] = [];
  setContentType(t: string): void {
    this.contentTypeCalls.push(t);
  }
  override _write(chunk: Buffer, _enc: BufferEncoding, cb: (e?: Error | null) => void): void {
    this.chunks.push(Buffer.from(chunk));
    cb();
  }
  get bytes(): Buffer {
    return Buffer.concat(this.chunks);
  }
}

const DELIMITER = Buffer.alloc(8);

function split(bytes: Buffer): { prelude: Prelude; body: Buffer } {
  const at = bytes.indexOf(DELIMITER);
  if (at === -1) throw new Error("no prelude delimiter yet");
  return { prelude: JSON.parse(bytes.subarray(0, at).toString("utf8")) as Prelude, body: bytes.subarray(at + 8) };
}

async function until(cond: () => boolean, ms = 2000): Promise<void> {
  const deadline = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error("timed out waiting");
    await new Promise((r) => setTimeout(r, 5));
  }
}

type StreamCreatorLike = { writeHeaders(p: Prelude): Writable };
type FakeHandler = (event: unknown, opts: { streamCreator: StreamCreatorLike }) => Promise<unknown>;

beforeEach(() => {
  (globalThis as unknown as { awslambda?: unknown }).awslambda = {
    streamifyResponse: (fn: unknown) => fn,
  };
});
afterEach(() => {
  delete (globalThis as unknown as { awslambda?: unknown }).awslambda;
});

/** Runs the wrapper as Lambda would, with a converter that yields `headers` and `method`. */
async function run(handler: FakeHandler, rs: FakeResponseStream, headers: Record<string, string> = {}, method = "GET") {
  const converter = {
    name: "fake",
    convertFrom: async () => ({ type: "core", method, rawPath: "/app", url: "https://h/app", headers, query: {}, cookies: {}, remoteAddress: "" }),
    convertTo: async () => ({}),
  };
  const inner = (await wrapper.wrapper(handler as never, converter as never)) as (
    event: unknown,
    stream: Writable,
    context: { callbackWaitsForEmptyEventLoop: boolean },
  ) => Promise<void>;
  await inner({}, rs, { callbackWaitsForEmptyEventLoop: true });
}

/** A handler that behaves like OpenNext: write the prelude, then pipe a body into the stream. */
function respond(prelude: Prelude, chunks: string[]): FakeHandler {
  return async (_e, { streamCreator }) => {
    const out = streamCreator.writeHeaders(prelude);
    const src = new PassThrough();
    src.pipe(out);
    for (const c of chunks) src.write(c);
    src.end();
    return {};
  };
}

/** An HTML prelude, with extra headers and a status. */
const HTML = (headers: Record<string, string> = {}, statusCode = 200): Prelude => ({
  statusCode,
  cookies: [],
  headers: { "content-type": "text/html; charset=utf-8", ...headers },
});

describe("opsybots-apigw-streaming (customer-edition C spec 4.4)", () => {
  it("is named and streams, for open-next.output.json", () => {
    expect(wrapper.name).toBe("opsybots-apigw-streaming");
    expect(wrapper.supportStreaming).toBe(true);
  });

  it("writes the prelude, then 8 null bytes, then the body, and never the function-URL content type", async () => {
    const rs = new FakeResponseStream();
    await run(respond({ statusCode: 200, cookies: ["a=1"], headers: { "content-type": "application/octet-stream" } }, ["raw"]), rs);
    await finished(rs);
    const { prelude, body } = split(rs.bytes);
    expect(prelude.statusCode).toBe(200);
    expect(prelude.cookies).toEqual(["a=1"]);
    expect(body.toString()).toBe("raw");
    expect(rs.contentTypeCalls).toEqual([]);
  });

  it("sets the four security headers on every prelude, overriding an app value", async () => {
    const rs = new FakeResponseStream();
    await run(respond({ statusCode: 307, cookies: [], headers: { location: "/app/login", "x-frame-options": "SAMEORIGIN" } }, []), rs);
    await finished(rs);
    const { prelude } = split(rs.bytes);
    expect(prelude.headers["strict-transport-security"]).toBe("max-age=63072000");
    expect(prelude.headers["x-frame-options"]).toBe("DENY");
    expect(prelude.headers["x-content-type-options"]).toBe("nosniff");
    expect(prelude.headers["referrer-policy"]).toBe("strict-origin-when-cross-origin");
    expect(SECURITY_HEADERS["strict-transport-security"]).not.toContain("includeSubDomains");
  });

  it("gzips a compressible body when gzip is accepted, dropping content-length and adding vary", async () => {
    const rs = new FakeResponseStream();
    const page = "<p>" + "findings ".repeat(400) + "</p>";
    await run(respond(HTML({ "content-length": String(page.length), vary: "rsc, next-router-state-tree" }), [page]), rs, { "accept-encoding": "br, gzip" });
    await finished(rs);
    const { prelude, body } = split(rs.bytes);
    expect(prelude.headers["content-encoding"]).toBe("gzip");
    expect(prelude.headers["content-length"]).toBeUndefined();
    expect(prelude.headers.vary).toBe("rsc, next-router-state-tree, accept-encoding");
    expect(zlib.gunzipSync(body).toString()).toBe(page);
  });

  it("does not gzip when the client does not accept it, but still varies on it", async () => {
    const rs = new FakeResponseStream();
    await run(respond(HTML(), ["<p>hi</p>"]), rs, {});
    await finished(rs);
    const { prelude, body } = split(rs.bytes);
    expect(prelude.headers["content-encoding"]).toBeUndefined();
    expect(prelude.headers.vary).toBe("accept-encoding");
    expect(body.toString()).toBe("<p>hi</p>");
  });

  // Spec 6.1: a response the wrapper must not compress stays as the app wrote it even when the
  // client accepts gzip, and does not vary on Accept-Encoding (spec section 10, item 1).
  it.each([
    ["a non-compressible type", { statusCode: 200, cookies: [], headers: { "content-type": "image/png" } }, "GET", "png-bytes"],
    ["an existing content-encoding", { statusCode: 200, cookies: [], headers: { "content-type": "text/html", "content-encoding": "br" } }, "GET", "already-encoded"],
    ["a 204", { statusCode: 204, cookies: [], headers: { "content-type": "text/html" } }, "GET", ""],
    ["a HEAD request", { statusCode: 200, cookies: [], headers: { "content-type": "text/html" } }, "HEAD", ""],
    ["a content-length under 1,024", { statusCode: 200, cookies: [], headers: { "content-type": "text/html", "content-length": "5" } }, "GET", "small"],
  ] as [string, Prelude, string, string][])("leaves %s uncompressed when gzip is accepted", async (_what, prelude, method, body) => {
    // writeHeaders mutates the prelude it is given, so read the expectation first.
    const expectedEncoding = prelude.headers["content-encoding"];
    const rs = new FakeResponseStream();
    await run(respond(prelude, body === "" ? [] : [body]), rs, { "accept-encoding": "gzip" }, method);
    await finished(rs);
    const { prelude: out, body: bytes } = split(rs.bytes);
    expect(out.headers["content-encoding"]).toBe(expectedEncoding);
    expect(out.headers.vary).toBeUndefined();
    expect(bytes.toString()).toBe(body);
  });

  it("gzips when the client accepts any encoding with *", async () => {
    const rs = new FakeResponseStream();
    await run(respond(HTML(), ["<p>star</p>"]), rs, { "accept-encoding": "*" });
    await finished(rs);
    const { prelude, body } = split(rs.bytes);
    expect(prelude.headers["content-encoding"]).toBe("gzip");
    expect(zlib.gunzipSync(body).toString()).toBe("<p>star</p>");
  });

  // The flush: each write the app makes must reach the client before the next, or Suspense
  // streaming collapses into one late response (spike T1 and T4).
  it("flushes each write, so a streamed page arrives in pieces", async () => {
    const rs = new FakeResponseStream();
    let midway = Buffer.alloc(0);
    const handler: FakeHandler = async (_e, { streamCreator }) => {
      const out = streamCreator.writeHeaders(HTML());
      const src = new PassThrough();
      src.pipe(out);
      src.write("<p>first</p>");
      await until(() => {
        try {
          return split(rs.bytes).body.length > 0;
        } catch {
          return false;
        }
      });
      await new Promise((r) => setTimeout(r, 20));
      midway = Buffer.from(rs.bytes);
      src.end("<p>second</p>");
      return {};
    };
    await run(handler, rs, { "accept-encoding": "gzip" });
    await finished(rs);
    const partial = zlib.gunzipSync(split(midway).body, { finishFlush: zlib.constants.Z_SYNC_FLUSH });
    expect(partial.toString()).toBe("<p>first</p>");
    expect(zlib.gunzipSync(split(rs.bytes).body).toString()).toBe("<p>first</p><p>second</p>");
  });

  it("passes an OpenNext 500 through with the headers and a gzip body", async () => {
    const rs = new FakeResponseStream();
    await run(respond(HTML({}, 500), ["<h1>500</h1>"]), rs, { "accept-encoding": "gzip" });
    await finished(rs);
    const { prelude, body } = split(rs.bytes);
    expect(prelude.statusCode).toBe(500);
    expect(prelude.headers["x-frame-options"]).toBe("DENY");
    expect(zlib.gunzipSync(body).toString()).toBe("<h1>500</h1>");
  });

  // What OpenNext does on writeHead after a flush: flushHeaders again, which pipes its response into
  // whatever writeHeaders returns again.
  it("acts once: a second writeHeaders call writes no second prelude, and its pipe adds no second body", async () => {
    const rs = new FakeResponseStream();
    const handler: FakeHandler = async (_e, { streamCreator }) => {
      const first = streamCreator.writeHeaders({ statusCode: 200, cookies: [], headers: { "content-type": "application/octet-stream" } });
      const src = new PassThrough();
      src.pipe(first);
      const second = streamCreator.writeHeaders({ statusCode: 500, cookies: [], headers: {} });
      expect(second).not.toBe(first);
      src.pipe(second);
      src.end("body");
      return {};
    };
    await run(handler, rs);
    await finished(rs);
    const { prelude, body } = split(rs.bytes);
    expect(prelude.statusCode).toBe(200);
    expect(body.toString()).toBe("body");
  });

  it("lets a rejection before any headers propagate out of the wrapper", async () => {
    const rs = new FakeResponseStream();
    const handler: FakeHandler = async () => {
      throw new Error("boom before headers");
    };
    await expect(run(handler, rs)).rejects.toThrow("boom before headers");
  });

  it("ends the response on an error emitted on it, raising no uncaught exception", async () => {
    const rs = new FakeResponseStream();
    const handler: FakeHandler = async (_e, { streamCreator }) => {
      streamCreator.writeHeaders({ statusCode: 200, cookies: [], headers: { "content-type": "application/octet-stream" } });
      rs.emit("error", new Error("socket gone"));
      return {};
    };
    await run(handler, rs);
    await until(() => rs.writableEnded || rs.destroyed);
  });

  // Next destroys OpenNext's response object when a render fails partway (spec 2.4 item 11), and
  // OpenNext's .pipe passes no error on, so the wrapper must see it on the piped-in source.
  it.each([
    ["gzip", { "accept-encoding": "gzip" }, "text/html; charset=utf-8"],
    ["identity", {}, "application/octet-stream"],
  ])("on the %s path, an error after the first byte destroys the response with that error", async (_p, headers, type) => {
    const rs = new FakeResponseStream();
    rs.on("error", () => {});
    const handler: FakeHandler = async (_e, { streamCreator }) => {
      const out = streamCreator.writeHeaders({ statusCode: 200, cookies: [], headers: { "content-type": type } });
      const src = new PassThrough();
      src.pipe(out);
      src.write("first chunk");
      await new Promise((r) => setTimeout(r, 10));
      src.destroy(new Error("render failed"));
      return {};
    };
    await run(handler, rs, headers as Record<string, string>);
    await until(() => rs.destroyed);
    expect(rs.errored?.message).toBe("render failed");
  });
});

describe("acceptsGzip", () => {
  it.each([
    ["gzip", true],
    ["br, gzip", true],
    ["gzip;q=0.5", true],
    ["*", true],
    ["br, *;q=0.1", true],
    ["gzip;q=0", false],
    ["*;q=0", false],
    ["*, gzip;q=0", false],
    ["br", false],
    ["identity", false],
    ["", false],
  ])("%s -> %s", (value, expected) => {
    expect(acceptsGzip(value)).toBe(expected);
  });

  it("is false when the header is absent", () => {
    expect(acceptsGzip(undefined)).toBe(false);
  });
});

describe("isCompressible", () => {
  it.each([
    ["text/html; charset=utf-8", true],
    ["text/x-component", true],
    ["text/csv;charset=utf-8", true],
    ["application/json", true],
    ["application/javascript", true],
    ["application/xml", true],
    ["application/atom+xml", true],
    ["image/svg+xml", true],
    ["application/problem+json", true],
    ["text/event-stream", false],
    ["image/png", false],
    ["application/zip", false],
    ["application/octet-stream", false],
  ])("%s -> %s", (type, expected) => {
    expect(isCompressible(type)).toBe(expected);
  });

  it("is false with no content type", () => {
    expect(isCompressible(undefined)).toBe(false);
  });
});

describe("eligibleForGzip", () => {
  const html = (headers: Record<string, string> = {}, statusCode = 200): Prelude => ({
    statusCode,
    cookies: [],
    headers: { "content-type": "text/html", ...headers },
  });

  it("allows an ordinary page", () => {
    expect(eligibleForGzip(html(), "GET")).toBe(true);
    expect(eligibleForGzip(html({ "content-length": "2048" }), "GET")).toBe(true);
    expect(eligibleForGzip(html({ "content-length": "1024" }), "GET")).toBe(true);
  });

  it.each([
    ["an existing content-encoding", html({ "content-encoding": "br" }), "GET"],
    ["a content-range", html({ "content-range": "bytes 0-9/100" }), "GET"],
    ["cache-control no-transform", html({ "cache-control": "private, no-transform" }), "GET"],
    ["a 204", html({}, 204), "GET"],
    ["a 206", html({}, 206), "GET"],
    ["a 304", html({}, 304), "GET"],
    ["a HEAD request", html(), "HEAD"],
    ["a content-length under 1,024", html({ "content-length": "1023" }), "GET"],
  ])("refuses %s", (_what, prelude, method) => {
    expect(eligibleForGzip(prelude, method)).toBe(false);
  });
});

describe("addVary", () => {
  it("adds accept-encoding once, keeping existing values", () => {
    const h: Record<string, string> = { vary: "rsc" };
    addVary(h);
    addVary(h);
    expect(h.vary).toBe("rsc, accept-encoding");
  });

  it("does not add it again when present in another case", () => {
    const h: Record<string, string> = { vary: "Accept-Encoding" };
    addVary(h);
    expect(h.vary).toBe("Accept-Encoding");
  });

  it("sets it when there is no vary", () => {
    const h: Record<string, string> = {};
    addVary(h);
    expect(h.vary).toBe("accept-encoding");
  });
});
