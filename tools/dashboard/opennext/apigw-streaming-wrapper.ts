// SPDX-License-Identifier: Apache-2.0
import zlib from "node:zlib";
import { finished, pipeline, Writable, type Readable } from "node:stream";
import type { StreamCreator } from "@opennextjs/aws/types/open-next.js";
import type { Wrapper, WrapperHandler } from "@opennextjs/aws/types/overrides.js";

/**
 * The customer edition's wrapper (customer-edition C spec 4.4), OpenNext override name
 * "opsybots-apigw-streaming". It follows OpenNext's aws-apigw-streaming wrapper (the JSON prelude
 * and 8 null bytes API Gateway's STREAM mode expects) and adds what that wrapper leaves out:
 *
 * - gzip, which OpenNext's wrapper never applies on the claim that API Gateway streaming cannot
 *   carry an encoded body; the spike disproved that (spike finding 1, test T4);
 * - the security headers (SECURITY_HEADERS below), on EVERY response the function writes,
 *   including the proxy's redirects and OpenNext's error fallbacks, which skip next.config headers
 *   (spec 2.4 item 1). HSTS has no includeSubDomains (decision 10).
 *
 * Like the converter, it runs before Next and is compiled by OpenNext's esbuild: never call
 * basePath or appPath from lib/front-door.ts here.
 *
 * Errors: one Next raises AFTER the first byte reaches this wrapper through the piped-in source and
 * resets the stream (watchSource below). One raised BEFORE it, when Next destroys OpenNext's
 * response before anything was piped, never reaches this wrapper: it is an uncaught exception in the
 * invocation, as with OpenNext's stock wrappers, so Lambda reports an error and API Gateway answers
 * 502, with the headers E's gateway responses add.
 */

/** The prelude OpenNext hands writeHeaders. Header names arrive lowercase. */
export type Prelude = Parameters<StreamCreator["writeHeaders"]>[0];

/** The Lambda Node runtime's streaming global, present only inside Lambda (tests stub it). */
declare const awslambda: {
  streamifyResponse(
    handler: (
      event: unknown,
      responseStream: Writable,
      context: { callbackWaitsForEmptyEventLoop: boolean },
    ) => Promise<void>,
  ): (...args: unknown[]) => unknown;
};

/** The security headers written on every response. HSTS has no includeSubDomains (decision 10),
 *  and nothing preloads. */
export const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  "strict-transport-security": "max-age=63072000",
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
};

const NO_TRANSFORM_STATUS = new Set([204, 206, 304]);
const COMPRESSIBLE_APPLICATION = new Set([
  "application/json",
  "application/javascript",
  "application/xml",
  "image/svg+xml",
]);
/** CloudFront's own floor is 1,000 bytes; a streamed page has no length and always qualifies. */
const MIN_LENGTH = 1024;

/** Whether an Accept-Encoding value allows gzip, honouring q-values: a listed gzip decides by its
 *  own q, otherwise "*" decides. "gzip;q=0" and "*;q=0" both mean no. */
export function acceptsGzip(acceptEncoding: string | undefined): boolean {
  if (!acceptEncoding) return false;
  let gzip: number | undefined;
  let star: number | undefined;
  for (const part of acceptEncoding.split(",")) {
    const [token, ...params] = part.split(";");
    const name = (token ?? "").trim().toLowerCase();
    if (name === "") continue;
    let q = 1;
    for (const param of params) {
      const m = /^\s*q\s*=\s*([0-9.]+)\s*$/i.exec(param);
      if (m) q = Number(m[1]);
    }
    if (Number.isNaN(q)) q = 0;
    if (name === "gzip") gzip = q;
    else if (name === "*") star = q;
  }
  if (gzip !== undefined) return gzip > 0;
  return star !== undefined && star > 0;
}

/** Text and structured text, never an event stream, an image or an archive. */
export function isCompressible(contentType: string | undefined): boolean {
  if (!contentType) return false;
  const type = (contentType.split(";")[0] ?? "").trim().toLowerCase();
  if (type === "text/event-stream") return false;
  if (type.startsWith("text/")) return true;
  if (COMPRESSIBLE_APPLICATION.has(type)) return true;
  return type.endsWith("+json") || type.endsWith("+xml");
}

/** Every condition for gzip except the client's Accept-Encoding (spec 4.4). */
export function eligibleForGzip(prelude: Prelude, method: string): boolean {
  const h = prelude.headers;
  if (!isCompressible(h["content-type"])) return false;
  if (h["content-encoding"] || h["content-range"]) return false;
  if (/(^|,)\s*no-transform\s*(,|$)/i.test(h["cache-control"] ?? "")) return false;
  if (NO_TRANSFORM_STATUS.has(prelude.statusCode) || method.toUpperCase() === "HEAD") return false;
  const length = h["content-length"];
  if (length !== undefined && Number(length) < MIN_LENGTH) return false;
  return true;
}

/** Adds accept-encoding to Vary once, keeping Next's own values. */
export function addVary(headers: Record<string, string>): void {
  const current = headers.vary;
  if (!current) {
    headers.vary = "accept-encoding";
    return;
  }
  const present = current.split(",").some((v) => v.trim().toLowerCase() === "accept-encoding");
  if (!present) headers.vary = `${current}, accept-encoding`;
}

/**
 * After the first byte, Next reports a failed render by destroying OpenNext's response object,
 * which reaches `target` only through OpenNext's own .pipe, and .pipe passes no error on (spec 2.4
 * item 11). So watch the source that pipes in, and destroy `target` with its error, so the Lambda
 * runtime takes its error path and the client sees the stream reset instead of a hang.
 */
function watchSource(target: Writable): void {
  target.once("pipe", (source: Readable) => {
    finished(source, { writable: false }, (err) => {
      if (err && !target.destroyed) target.destroy(err);
    });
  });
}

const handler: WrapperHandler = async (openNextHandler, converter) =>
  awslambda.streamifyResponse(async (event, responseStream, context) => {
    context.callbackWaitsForEmptyEventLoop = false;
    const internalEvent = await converter.convertFrom(event);
    // As both stock wrappers do: without it, an error on the identity path, where the response
    // stream itself is returned, would be an uncaught exception.
    responseStream.on("error", () => {
      if (!responseStream.destroyed) responseStream.end();
    });
    const acceptEncoding = internalEvent.headers["accept-encoding"];
    let chosen: Writable | undefined;

    const streamCreator: StreamCreator = {
      writeHeaders(prelude) {
        // OpenNext's flushHeaders has no re-entrancy guard, writeHead always calls it, and it pipes
        // its response into whatever this returns on EVERY call. So a second call gets a sink that
        // discards: the prelude is written once and the body is not written twice.
        if (chosen) return new Writable({ write: (_chunk, _encoding, callback) => callback() });
        for (const [name, value] of Object.entries(SECURITY_HEADERS)) prelude.headers[name] = value;
        const eligible = eligibleForGzip(prelude, internalEvent.method);
        if (eligible) addVary(prelude.headers);
        const gzip = eligible && acceptsGzip(acceptEncoding);
        if (gzip) {
          delete prelude.headers["content-length"];
          prelude.headers["content-encoding"] = "gzip";
        }
        responseStream.write(JSON.stringify(prelude));
        responseStream.write(new Uint8Array(8));
        if (gzip) {
          const gz = zlib.createGzip({ level: 6, flush: zlib.constants.Z_SYNC_FLUSH });
          pipeline(gz, responseStream, () => {});
          chosen = gz;
        } else {
          chosen = responseStream;
        }
        watchSource(chosen);
        return chosen;
      },
    };

    await openNextHandler(internalEvent, { streamCreator });
  });

const wrapper: Wrapper = {
  name: "opsybots-apigw-streaming",
  wrapper: handler,
  supportStreaming: true,
};

export default wrapper;
