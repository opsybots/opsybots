// SPDX-License-Identifier: Apache-2.0
import { afterEach, beforeEach, describe, it, expect, vi } from "vitest";
import { REQUIRED_ENV, SECRET_RESOLVE_TIMEOUT_MS } from "@/lib/health/checks";

const { secretsGet, dbExecute } = vi.hoisted(() => ({ secretsGet: vi.fn(), dbExecute: vi.fn() }));

// The route pings the control-plane DB; mock it so the DB check is controllable without a real
// database (it resolves unless a test says otherwise). Config presence is driven by the stubbed env
// below.
vi.mock("@/lib/tenancy/db", () => ({
  getDb: () => ({ execute: (...a: unknown[]) => dbExecute(...a) }),
}));
// The ONE seam to Secrets Manager (serverless Phase 3). lib/secrets.ts reads a secret by ARN through
// a Powertools SecretsProvider; replacing the class lets an ARN-configured test run the real
// accessor, the real checks and the real route without reaching AWS.
vi.mock("@aws-lambda-powertools/parameters/secrets", () => ({
  SecretsProvider: vi.fn(function () {
    return { get: (...a: unknown[]) => secretsGet(...a) };
  }),
}));

import { GET } from "./route";

function captureStderr(): () => string[] {
  const spy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
  // Each marker is written as one line with a trailing newline; strip it so the existing
  // assertions, which substring-match the captured value, keep reading a bare JSON document.
  return () => spy.mock.calls.map((c) => String(c[0]).replace(/\n$/, ""));
}

beforeEach(() => {
  secretsGet.mockReset();
  dbExecute.mockReset();
  dbExecute.mockResolvedValue(undefined);
});

type Marker = { opsEvent: string; failed?: string[]; detail?: Record<string, string | null> };

/** The health_check_failed marker among the captured lines, as the raw line and parsed. */
function healthMarker(lines: string[]): { raw: string; marker: Marker } {
  const raw = lines.find((l) => (JSON.parse(l) as Marker).opsEvent === "health_check_failed");
  if (raw === undefined) throw new Error("no health_check_failed marker was emitted");
  return { raw, marker: JSON.parse(raw) as Marker };
}
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

function stubRequiredConfig() {
  for (const k of REQUIRED_ENV) vi.stubEnv(k, "set");
}

describe("health endpoint", () => {
  it("returns 200 {status:ok} when config is present and the DB is reachable", async () => {
    stubRequiredConfig();
    const res = await GET();
    expect(res.status).toBe(200);
    expect((await res.json()).status).toBe("ok");
  });

  it("returns 503 {status:degraded} when a required dependency is unavailable", async () => {
    stubRequiredConfig();
    vi.stubEnv("DSQL_ENDPOINT", ""); // a missing required var makes the config check fail
    const read = captureStderr();
    const res = await GET();
    expect(res.status).toBe(503);
    expect((await res.json()).status).toBe("degraded");
    // The marker says WHY, for the operator: the failed check's detail, which for config is the
    // missing variables' NAMES. Only failed checks appear in the map.
    const { marker } = healthMarker(read());
    expect(marker.failed).toEqual(["config"]);
    expect(marker.detail).toEqual({ config: "missing: DSQL_ENDPOINT" });
  });

  // probe() records a failure's error NAME. An error with no name must not fall back to its
  // message: the marker reaches CloudWatch, and a driver's message can carry a host, an address or
  // a connection string. A fixed word goes there instead.
  it("puts a fixed word, never the error's message, in the marker when a failure has no name", async () => {
    stubRequiredConfig();
    dbExecute.mockRejectedValue(
      Object.assign(new Error("connect ECONNREFUSED 10.0.0.1:5432 for user opsybots_app"), { name: "" }),
    );
    const read = captureStderr();
    const res = await GET();
    expect(res.status).toBe(503);
    const { raw, marker } = healthMarker(read());
    expect(marker.failed).toEqual(["database"]);
    expect(marker.detail).toEqual({ database: "unreachable" });
    for (const text of ["ECONNREFUSED", "10.0.0.1", "opsybots_app"]) expect(raw).not.toContain(text);
  });
});

const COGNITO_ARN =
  "arn:aws:secretsmanager:us-east-1:111122223333:secret:opsybots/dashboard/cognito-client-secret-AbCdEf";
const SECRET_VALUES: Record<string, string> = {
  [COGNITO_ARN]: "cognito-value-7f3a",
};

/** The web Lambda's shape: every plain var set, the secret present ONLY as <NAME>_ARN. */
function stubLambdaShape() {
  stubRequiredConfig();
  vi.stubEnv("COGNITO_CLIENT_SECRET", "");
  vi.stubEnv("COGNITO_CLIENT_SECRET_ARN", COGNITO_ARN);
}

describe("health endpoint with secrets by ARN (the web Lambda, serverless Phase 3)", () => {
  // Scoped to this describe only, so no other test's timing changes.
  afterEach(() => vi.useRealTimers());

  it("returns 200 with every check ok when the Cognito secret resolves, and never echoes a value", async () => {
    stubLambdaShape();
    secretsGet.mockImplementation(async (arn: string) => SECRET_VALUES[arn]);
    const read = captureStderr();

    const res = await GET();

    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.checks).toEqual([
      { name: "config", ok: true },
      { name: "database", ok: true },
      { name: "cognito-secret", ok: true },
    ]);
    expect(secretsGet.mock.calls.map((c) => c[0])).toEqual([COGNITO_ARN]);
    const everything = JSON.stringify(body) + read().join("\n");
    for (const value of Object.values(SECRET_VALUES)) expect(everything).not.toContain(value);
  });

  it("returns 503 and names cognito-secret in the marker when the Cognito secret cannot be read", async () => {
    stubLambdaShape();
    secretsGet.mockRejectedValue(Object.assign(new Error("not authorized"), { name: "AccessDeniedException" }));
    const read = captureStderr();

    const res = await GET();

    expect(res.status).toBe(503);
    const body = await res.json();
    // #478: the PUBLIC body carries only {name, ok} per check, nothing else. A route that drops
    // publicView (the #478 regression) leaks the error's name/detail here and fails this exact
    // shape even though it would still pass the substring check below on its own.
    expect(body.checks).toEqual([
      { name: "config", ok: true },
      { name: "database", ok: true },
      { name: "cognito-secret", ok: false },
    ]);
    const { raw, marker } = healthMarker(read());
    expect(marker.failed).toEqual(["cognito-secret"]);
    // The marker says WHY (spec 5.4 item 1): a responder must tell a Secrets Manager failure from a
    // database timeout. Each FAILED check maps to its detail, the error's NAME, and nothing else:
    // no passing check, no ARN, no message text ("... is unavailable: reading ..._ARN ...").
    expect(marker.detail).toEqual({ "cognito-secret": "SecretUnavailableError" });
    expect(raw).not.toContain("_ARN");
    expect(raw).not.toContain("unavailable:");
    expect(raw).not.toContain("not authorized");
    expect(JSON.stringify(body)).not.toContain("AccessDenied");
  });

  // Proves the production default reaches the route end to end, with no override anywhere in
  // route.ts: the only thing setting the settle time is the one default under test.
  it("bounds the cognito-secret read at SECRET_RESOLVE_TIMEOUT_MS in production, with no override in the route", async () => {
    vi.useFakeTimers();
    stubLambdaShape();
    secretsGet.mockImplementation(() => new Promise<string>(() => {}));
    const read = captureStderr();

    let settled = false;
    const resPromise = GET().then((res) => {
      settled = true;
      return res;
    });

    await vi.advanceTimersByTimeAsync(SECRET_RESOLVE_TIMEOUT_MS - 1);
    expect(settled).toBe(false);

    await vi.advanceTimersByTimeAsync(1);
    const res = await resPromise;
    expect(settled).toBe(true);
    expect(res.status).toBe(503);
    // The marker says WHY for a timeout too: TimeoutError, not a bare Error.
    expect(healthMarker(read()).marker.detail).toEqual({ "cognito-secret": "TimeoutError" });
  });
});

describe("health endpoint when healthy", () => {
  it("an install with a reachable database and readable secret is ok and quiet", async () => {
    stubRequiredConfig();
    const read = captureStderr();
    const res = await GET();
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.checks).toEqual([
      { name: "config", ok: true },
      { name: "database", ok: true },
      { name: "cognito-secret", ok: true },
    ]);
    expect(read()).toEqual([]);
  });
});
