// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { ACCESS_TOKEN_COOKIE, ID_TOKEN_COOKIE, REFRESH_TOKEN_COOKIE } from "../lib/auth/cookie-names";
import { CLIENT_IP_HEADER } from "../lib/front-door";

/**
 * What the OpenNext build put in the web function (serverless Phase 3, spec 5.3 item 3, and F12).
 *
 * `pnpm build:lambda:api-gateway` writes `.open-next/`. This file asserts specific paths inside
 * `.open-next/server-functions/default`, the directory that becomes the function's zip, and every
 * assertion names the one file it is about, so none can pass on an unrelated match.
 *
 * With no `.open-next/` (a plain `pnpm test`, which runs before any build) the checks SKIP, with a
 * note saying so. dashboard-ci and the release build run this file again after
 * `pnpm build:lambda:api-gateway` with REQUIRE_OPENNEXT_BUNDLE=1, where a missing bundle FAILS
 * instead. A test outside this repository pins that its CI does, so those steps cannot be deleted while
 * every check here skips green.
 */

const DASHBOARD_ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const OPEN_NEXT = join(DASHBOARD_ROOT, ".open-next");
/** The server function's root: `/var/task` once deployed. */
const FN = join(OPEN_NEXT, "server-functions", "default");
/** OpenNext writes this last, so its presence means a build that finished. */
const OUTPUT_JSON = join(OPEN_NEXT, "open-next.output.json");

const REQUIRED = process.env.REQUIRE_OPENNEXT_BUNDLE === "1";
/**
 * Next 16.3.4's build id whenever deploymentId is set: getBuildId in next/dist/build/index.js
 * returns this constant and never calls next.config.ts's generateBuildId. A Next upgrade that
 * changes it fails the build id check below until this is updated.
 */
const NEXT_FIXED_BUILD_ID = "build-TfctsWXpff2fKS";
const PRESENT = existsSync(OUTPUT_JSON);

/** Every .js and .mjs file under `dir`, recursively. [] when it is absent. */
function jsFilesUnder(dir: string): string[] {
  if (!existsSync(dir)) return [];
  return (readdirSync(dir, { recursive: true }) as string[])
    .filter((f) => /\.m?js$/.test(f))
    .map((f) => join(dir, f));
}

/**
 * Every regular file under `dir`, recursively, skipping any path with a `node_modules` segment.
 * [] when `dir` is absent. Symbolic links are not followed or returned: a link names a file that is
 * listed under its own path or lies outside the bundle.
 */
function filesUnder(dir: string): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => join(e.parentPath, e.name))
    .filter((f) => !relative(dir, f).split(sep).includes("node_modules"));
}

/**
 * Turbopack compiles each server entry to a small stub that requires the Turbopack runtime
 * (relative to the stub) and then loads chunks by path (relative to `.next/`), e.g.
 *   var R=require("./chunks/[turbopack]_runtime.js")("server/instrumentation.js")
 *   R.c("server/chunks/instrumentation_ts_1oq3o45._.js")
 * The stub existing proves little; OpenNext #1175 and #1239 are exactly stubs whose chunks were
 * not traced into the bundle. So this returns every file the stub will load, as paths relative to
 * the function root.
 */
function stubLoads(stub: string): { runtime: string | undefined; chunks: string[] } {
  const abs = join(FN, stub);
  const text = readFileSync(abs, "utf8");
  const req = /require\("([^"]+)"\)/.exec(text)?.[1];
  const runtime = req === undefined ? undefined : relative(FN, resolve(dirname(abs), req));
  const chunks = [...text.matchAll(/R\.c\("([^"]+)"\)/g)].map((m) => join(".next", m[1]!));
  return { runtime, chunks };
}

/**
 * Next's own build-time file trace: `<entry>.nft.json`, written next to each source entry in the
 * SOURCE .next/ (never copied into the bundle), lists every file that entry needs to run,
 * node_modules included. `stubLoads` above only follows a stub's own `R.c(...)` calls, and that is
 * exactly what OpenNext #1175 showed is not the whole story: an error page's "use client" subtree
 * is reached at runtime through its `page_client-reference-manifest.js`'s `ssrModuleMapping`, not
 * through the page's own stub, so a chunk named only there can be missing from the bundle while
 * the stub-only check above stays green. OpenNext mirrors each entry's own directory depth inside
 * the bundle, so a `.next/server/app/_not-found/page.js.nft.json` entry (a `.next/` chunk or a
 * `../../../../node_modules/...` path alike) is relative to that same directory INSIDE `FN`, not
 * to the source `.next/`. Resolving every entry against `FN` (rather than filtering to only the
 * ones that stay under the source `.next/`) locates all of them, chunks and node_modules both, in
 * the bundle that actually ships.
 */
function nftEntries(stub: string): string[] {
  const nft = JSON.parse(readFileSync(join(DASHBOARD_ROOT, `${stub}.nft.json`), "utf8")) as {
    files: string[];
  };
  return nft.files.map((f) => resolve(FN, dirname(stub), f));
}

/**
 * The server entries the dashboard cannot run without: the compiled instrumentation hook (the only
 * source of the `unhandled_server_error` marker), the compiled proxy (Next 16's Node `proxy.ts`,
 * bundled inside the server function, which gates every signed-in page), and the two error pages
 * OpenNext's open Turbopack tracing issues name.
 */
const STUBS = [
  ".next/server/instrumentation.js",
  ".next/server/middleware.js",
  ".next/server/app/_not-found/page.js",
  ".next/server/app/_global-error/page.js",
];

describe("OpenNext bundle is present", () => {
  it("exists, or the run says why it skipped", (ctx) => {
    if (!PRESENT && !REQUIRED) {
      ctx.skip(
        "no .open-next/open-next.output.json: run `pnpm build:lambda:api-gateway` on " +
          "Node 24 to check the bundle locally (dashboard-ci runs this file with REQUIRE_OPENNEXT_BUNDLE=1)",
      );
    }
    expect(PRESENT, `${relative(DASHBOARD_ROOT, OUTPUT_JSON)} is missing`).toBe(true);
  });
});

describe.skipIf(!PRESENT)("OpenNext server function bundle", () => {
  it("builds the default function with the api-gateway wrapper and no caches", () => {
    const output = JSON.parse(readFileSync(OUTPUT_JSON, "utf8"));
    expect(output.origins.default).toMatchObject({
      type: "function",
      handler: "index.handler",
      bundle: ".open-next/server-functions/default",
      streaming: true,
      wrapper: "opsybots-apigw-streaming",
      converter: "opsybots-apigw-v1",
      incrementalCache: "dummy",
      tagCache: "dummy",
      queue: "dummy",
    });
    expect(output.additionalProps).toMatchObject({
      disableIncrementalCache: true,
      disableTagCache: true,
    });
  });

  /**
   * Where the wrapper's code is. The wrapper is function-valued, so it compiles to OpenNext's
   * `dummy` in index.mjs and lives in the compiled configuration, open-next.config.mjs, which
   * OpenNext copies unminified into every function (customer-edition C spec 2.4 item 4).
   */
  const WRAPPER_FILE = "open-next.config.mjs";
  const INTEGRATION_CONTENT_TYPE = "application/vnd.awslambda.http-integration-response";

  it(`${WRAPPER_FILE} holds the streaming wrapper`, () => {
    // awslambda.streamifyResponse is the Lambda runtime global only a streaming wrapper calls. A
    // buffered wrapper returns a result object instead, which a streaming integration would send
    // to the browser as the raw response body.
    expect(readFileSync(join(FN, WRAPPER_FILE), "utf8")).toContain("awslambda.streamifyResponse");
  });

  it("never sets the function URL's integration content type, which API Gateway would forward onto the wire", () => {
    expect(readFileSync(join(FN, "open-next.config.mjs"), "utf8")).not.toContain(INTEGRATION_CONTENT_TYPE);
    expect(readFileSync(join(FN, "index.mjs"), "utf8")).not.toContain(INTEGRATION_CONTENT_TYPE);
  });

  it("compiles the converter in, with its client-IP and gate-bypass rules", () => {
    const compiled = readFileSync(join(FN, "open-next.config.mjs"), "utf8");
    expect(compiled).toContain(CLIENT_IP_HEADER);
    expect(compiled).toContain("x-prerender-revalidate");
  });

  it("index.mjs loads the proxy from middleware.mjs, inside this function", () => {
    expect(existsSync(join(FN, "middleware.mjs")), "middleware.mjs is missing").toBe(true);
    expect(readFileSync(join(FN, "index.mjs"), "utf8")).toContain('import("./middleware.mjs")');
  });

  it.each(STUBS)("%s and every chunk it loads are in the bundle", (stub) => {
    expect(existsSync(join(FN, stub)), `${stub} is missing`).toBe(true);
    const { runtime, chunks } = stubLoads(stub);
    // If either is empty, Turbopack changed its stub format and this parser no longer reads it:
    // fail, rather than pass on a list of nothing.
    expect(runtime, `${stub}: no require("...") of the Turbopack runtime found`).toBeDefined();
    expect(chunks.length, `${stub}: no R.c("...") chunk loads found`).toBeGreaterThan(0);
    const missing = [runtime!, ...chunks].filter((p) => !existsSync(join(FN, p)));
    expect(missing, `${stub} loads files the bundle does not contain`).toEqual([]);
  });

  it.each(STUBS)("%s: every file its .nft.json names is in the bundle", (stub) => {
    const entries = nftEntries(stub);
    // An empty list means the source .nft.json is missing or Next changed its shape: fail rather
    // than pass on checking nothing (same reasoning as the runtime/chunks checks above).
    expect(entries.length, `${stub}.nft.json: no files found`).toBeGreaterThan(0);
    const missing = entries.filter((p) => !existsSync(p));
    expect(missing, `${stub}: files its .nft.json names are missing from the bundle`).toEqual([]);
    // OpenNext #1175's class of bug is a file the build silently failed to copy; the mirror image
    // is a traced file that exists on the build machine only because it resolves through a symlink
    // pointing outside FN (an absolute symlink, or one escaping via "../"). That passes existsSync
    // here but dangles once FN alone is deployed to Lambda, so pin every entry's REAL path under
    // FN's real path too.
    const fnReal = realpathSync(FN);
    const escaped = entries.filter((p) => {
      const real = realpathSync(p);
      return real !== fnReal && !real.startsWith(fnReal + sep);
    });
    expect(escaped, `${stub}: files whose real path escapes the bundle root ${fnReal}`).toEqual([]);
  });

  it("middleware.mjs imports the compiled proxy code, not a no-op", () => {
    // OpenNext #1239: 4.1.5 throws at build time when an app has no middleware, but a release that
    // fixes #1239 could instead build a no-op middleware.mjs that still exists and is still
    // imported by index.mjs, which would pass the two checks above with no auth gate wired up at
    // all. This names the one line middleware.mjs's Node-middleware branch emits, so a no-op or a
    // differently-wired middleware.mjs fails here instead of reading green.
    const middleware = readFileSync(join(FN, "middleware.mjs"), "utf8");
    expect(middleware).toContain('import("./.next/server/middleware.js")');
  });

  it("registers the proxy as a real Node middleware with matchers, not an empty stub", () => {
    const manifest = JSON.parse(
      readFileSync(join(FN, ".next", "server", "functions-config-manifest.json"), "utf8"),
    );
    const middlewareFn = manifest.functions?.["/_middleware"];
    expect(middlewareFn, "functions-config-manifest.json has no /_middleware entry").toBeDefined();
    expect(middlewareFn.runtime).toBe("nodejs");
    expect(middlewareFn.matchers?.length, "/_middleware has no matchers").toBeGreaterThan(0);
  });

  it("records the deployment id the build was given, so a stale tab hard-reloads", (ctx) => {
    const expected = process.env.NEXT_DEPLOYMENT_ID;
    if (!expected) {
      if (REQUIRED) {
        throw new Error(
          "REQUIRE_OPENNEXT_BUNDLE=1 needs NEXT_DEPLOYMENT_ID, the value the build ran with",
        );
      }
      ctx.skip("NEXT_DEPLOYMENT_ID is unset; set it to the value `pnpm build:lambda:api-gateway` ran with");
    }
    const files = JSON.parse(
      readFileSync(join(FN, ".next", "required-server-files.json"), "utf8"),
    );
    expect(files.config.deploymentId).toBe(expected);
  });

  // Customer-edition release engineering spec 4.8: two builds of a release agree on the build id.
  // Next 16.3.4 uses NEXT_FIXED_BUILD_ID while deploymentId is set, and next.config.ts's
  // generateBuildId returns the deployment id for a Next that calls it again, so the bundle's id is
  // one of the two. A Next that went back to a random id fails here, in dashboard-ci and inside the
  // release build, before reproduce.sh would find two builds disagreeing.
  it("gives the build an id every build of the release shares", (ctx) => {
    const deploymentId = process.env.NEXT_DEPLOYMENT_ID;
    if (!deploymentId) {
      if (REQUIRED) {
        throw new Error("REQUIRE_OPENNEXT_BUNDLE=1 needs NEXT_DEPLOYMENT_ID, the value the build ran with");
      }
      ctx.skip("NEXT_DEPLOYMENT_ID is unset; set it to the value `pnpm build:lambda:api-gateway` ran with");
    }
    const buildId = readFileSync(join(FN, ".next", "BUILD_ID"), "utf8").trim();
    expect([NEXT_FIXED_BUILD_ID, deploymentId]).toContain(buildId);
  });

  it("runs under Node 24 when required, proving the real runtime rather than the workflow text (spec D4)", (ctx) => {
    // The workflow-reading checks below can only prove what the YAML says, not what actually ran
    // it: a gate that is present but bypassed, or a rewritten job, could still hand this file to a
    // different Node. REQUIRE_OPENNEXT_BUNDLE=1 is exactly the flag dashboard-ci's real
    // bundle-contents step sets, immediately after its own OpenNext build in the same job, so
    // checking the interpreter's own version here proves the runtime regardless of how the
    // workflow is written. Not asserted outside REQUIRED so a local `pnpm build:lambda:api-gateway`
    // plus a plain vitest run on whatever Node the developer has installed is unaffected.
    if (!REQUIRED) {
      ctx.skip("only checked when REQUIRE_OPENNEXT_BUNDLE=1, dashboard-ci's real run");
    }
    expect(process.versions.node.split(".")[0], `running under node ${process.version}`).toBe(
      "24",
    );
  });

  it("records the /app basePath in required-server-files.json, with no build-time env inlined", () => {
    const files = JSON.parse(readFileSync(join(FN, ".next", "required-server-files.json"), "utf8"));
    expect(files.config.basePath).toBe("/app");
    // next.config.ts sets no `env`, so Next serializes an empty one. A value here is something the
    // build baked into every compiled target, which the config no longer does on purpose.
    expect(files.config.env ?? {}).toEqual({});
  });

  // A positive control for the converter's header: opennext/apigw-converter.ts writes the client IP
  // into CLIENT_IP_HEADER and lib/auth/client-ip.ts reads it, so the compiled app must carry the
  // header's name somewhere. If no server chunk does, the app reads some other header than the one
  // the converter writes and every client IP resolves to "unknown".
  it("compiles the app's read of the client IP header the converter writes", () => {
    const server = jsFilesUnder(join(FN, ".next", "server"));
    expect(server.length, "no compiled server files under .next/server").toBeGreaterThan(0);
    const holders = server.filter((f) => readFileSync(f, "utf8").includes(CLIENT_IP_HEADER));
    expect(
      holders.map((f) => relative(FN, f)),
      `no compiled server chunk contains ${CLIENT_IP_HEADER}`,
    ).not.toEqual([]);
  });

  it("compiles the proxy's matchers for the /app basePath", () => {
    const manifest = JSON.parse(
      readFileSync(join(FN, ".next", "server", "functions-config-manifest.json"), "utf8"),
    );
    const regexps: RegExp[] = manifest.functions["/_middleware"].matchers.map(
      (m: { regexp: string }) => new RegExp(m.regexp),
    );
    const gated = (p: string) => regexps.some((r) => r.test(p));
    const inside = ["/app", "/app/", "/app/fleet"];
    const outside = ["/app/login", "/app/_next/static/x"];
    for (const p of inside) expect(gated(p), `${p} should run the proxy`).toBe(true);
    for (const p of outside) expect(gated(p), `${p} should skip the proxy`).toBe(false);
  });

  /**
   * The built function, end to end, on a dot-segment path. The matchers above read a path; this
   * proves which path they are handed. OpenNext's handleRewrites replaces the event's rawPath with
   * new URL(url).pathname AFTER the proxy step, so a raw /login/%2e%2e/fleet skipped the proxy
   * (its matcher excludes login) and then rendered /fleet, until the converter
   * serialized the path first. The converter hands the proxy the path Next renders
   * (opennext/serialize-path.ts), so the gate answers it as it answers /fleet itself.
   */
  it("gates a dot-segment path through the converter as it gates /fleet", () => {
    const base = "/app";
    const answers = invokeBuilt([`${base}/fleet`, `${base}/login/%2e%2e/fleet`, `${base}/brand/%2E./fleet`]);
    const gate = { statusCode: 307, location: `${base}/login?next=%2Ffleet` };
    expect(answers).toEqual([gate, gate, gate]);
  });

  // Not dot segments: an encoded slash or backslash separates no segments for Next either, so these
  // still skip the proxy (its matcher sees "login" in both the raw and the decoded form) and only
  // OpenNext's route match stops them, with a 404. Red if a later OpenNext or Next decodes them
  // before routing, which would reopen the bypass above.
  it("answers an encoded slash or backslash after an excluded prefix with a 404", () => {
    const base = "/app";
    const answers = invokeBuilt([
      `${base}/login%2f..%2ffleet`,
      `${base}/login%5c..%5cfleet`,
      `${base}/api/auth%2f..%2ffleet`,
    ]);
    expect(answers).toEqual([{ statusCode: 404 }, { statusCode: 404 }, { statusCode: 404 }]);
  });

  /**
   * The MCP server's two public paths, which the gate lets through by exact match. API Gateway
   * checks an agent's token first, but only for the path as it was spelled, so every other spelling
   * must be stopped here. Loading the route also proves the MCP package and everything it brings
   * start from the bundle.
   */
  it("keeps the MCP server behind a token, however its path is spelled", () => {
    const cookie = [ID_TOKEN_COOKIE, ACCESS_TOKEN_COOKIE, REFRESH_TOKEN_COOKIE].map((n) => `${n}=x.y.z`);
    const post = (path: string, headers = {}) => ({ path, method: "POST", headers });
    const requests: BuiltRequest[] = [
      post("/app/mcp"),
      post("/app/x/../mcp"),
      post("/app/%6dcp"),
      post("/app/mcp", { Cookie: cookie.join("; ") }),
      { path: "/app/.well-known/oauth-protected-resource" },
      { path: "/app/mcp/x" },
    ];
    const base = "https://abc123.execute-api.us-east-1.amazonaws.com/app";
    const on = {
      OPSYBOTS_MCP_URL: `${base}/mcp`,
      OPSYBOTS_MCP_SIGN_IN_URL: "https://opsybots-x.auth.us-east-1.amazoncognito.com",
      OPSYBOTS_MCP_APPS_CLIENT_ID: "apps1",
      OPSYBOTS_MCP_OPS_AGENT_CLIENT_ID: "ops1",
      COGNITO_REGION: "us-east-1",
      COGNITO_USER_POOL_ID: "us-east-1_TESTPOOL",
    };
    const signIn = (next: string) => ({ statusCode: 307, location: `/app/login?next=${next}` });
    const encoded = signIn("%2F%256dcp");
    const below = signIn("%2Fmcp%2Fx");
    const missing = { statusCode: 404 };
    const refused = {
      statusCode: 401,
      challenge: `Bearer resource_metadata="${base}/.well-known/oauth-protected-resource", scope="${base}/mcp/findings.read"`,
    };
    expect(invokeBuilt(requests)).toEqual([missing, missing, encoded, missing, missing, below]);
    expect(invokeBuilt(requests, on)).toEqual([refused, refused, encoded, refused, { statusCode: 200 }, below]);
  });
});

/** One request to the built handler: a GET with no extra headers unless it says otherwise. */
interface BuiltRequest {
  path: string;
  method?: string;
  headers?: Record<string, string>;
}

/** A request the built handler can take: a REST event, as API Gateway delivers it. */
function eventFor({ path, method = "GET", headers = {} }: BuiltRequest): unknown {
  const host = "abc123.execute-api.us-east-1.amazonaws.com";
  const sent: Record<string, string> = { Host: host, Accept: "text/html", ...headers };
  return {
    resource: "/{proxy+}",
    path: path.replace(/^\/app/, "") || "/",
    httpMethod: method,
    headers: sent,
    multiValueHeaders: Object.fromEntries(Object.entries(sent).map(([name, value]) => [name, [value]])),
    queryStringParameters: null,
    multiValueQueryStringParameters: null,
    requestContext: { stage: "app", path, domainName: host, identity: { sourceIp: "198.51.100.10" } },
    body: null,
    isBase64Encoded: false,
  };
}

/**
 * Runs the built index.mjs in a child Node process (its own working directory and an environment of
 * `env` alone, so an empty one unless a test gives it, as in Lambda before configuration), with the
 * runtime's awslambda global stubbed the way web-artifact-pack.sh's load check stubs it, and returns
 * each response's status, Location and WWW-Authenticate. A bare path is a GET.
 * The wrapper writes OpenNext's prelude, JSON then eight zero bytes, before the body.
 */
function invokeBuilt(
  requests: (string | BuiltRequest)[],
  env: Record<string, string> = {},
): { statusCode: number; location?: string; challenge?: string }[] {
  const script = `
    import { Writable } from "node:stream";
    globalThis.awslambda = { streamifyResponse: (f) => f, HttpResponseStream: { from: (s) => s } };
    const { handler } = await import(process.cwd() + "/index.mjs");
    const out = [];
    for (const event of JSON.parse(process.env.BUNDLE_TEST_EVENTS)) {
      let buf = Buffer.alloc(0);
      const stream = new Writable({ write(c, _e, cb) { buf = Buffer.concat([buf, Buffer.from(c)]); cb(); } });
      stream.setContentType = () => {};
      const finished = new Promise((r) => stream.on("finish", r));
      await handler(event, stream, { callbackWaitsForEmptyEventLoop: true });
      await Promise.race([finished, new Promise((r) => setTimeout(r, 5000))]);
      const prelude = JSON.parse(buf.subarray(0, buf.indexOf(Buffer.alloc(8))).toString());
      const { location, "www-authenticate": challenge } = prelude.headers;
      out.push({ statusCode: prelude.statusCode, location, challenge });
    }
    process.stdout.write("BUNDLE_TEST_RESULT " + JSON.stringify(out) + "\\n");
    process.exit(0);
  `;
  // NODE_ENV stays unset, as on the web function, whose OpenNext adapter defaults it; Next's
  // typings make it a required key, hence the cast.
  const childEnv = {
    ...env,
    PATH: process.env.PATH ?? "",
    BUNDLE_TEST_EVENTS: JSON.stringify(
      requests.map((r) => eventFor(typeof r === "string" ? { path: r } : r)),
    ),
  };
  const stdout = execFileSync(process.execPath, ["--input-type=module", "-e", script], {
    cwd: FN,
    env: childEnv as unknown as NodeJS.ProcessEnv,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 60_000,
  });
  const line = stdout.split("\n").find((l) => l.startsWith("BUNDLE_TEST_RESULT "));
  if (line === undefined) throw new Error(`the built handler printed no result:\n${stdout}`);
  return JSON.parse(line.slice("BUNDLE_TEST_RESULT ".length));
}
