// SPDX-License-Identifier: Apache-2.0
import { afterEach, describe, it, expect, vi } from "vitest";
import {
  runHealthChecks,
  isHealthy,
  publicView,
  REQUIRED_ENV,
  SECRET_RESOLVE_TIMEOUT_MS,
  DB_PING_TIMEOUT_MS,
} from "./checks";

const fullEnv = Object.fromEntries(REQUIRED_ENV.map((k) => [k, "set"])) as NodeJS.ProcessEnv;

describe("runHealthChecks", () => {
  it("reports healthy when config is present and the DB ping resolves", async () => {
    const checks = await runHealthChecks({ env: fullEnv, pingDb: async () => {} });
    expect(isHealthy(checks)).toBe(true);
    expect(checks.map((c) => c.name).sort()).toEqual([
      "cognito-secret",
      "config",
      "database",
    ]);
  });

  it("fails the config check and names the missing vars", async () => {
    const env = { ...fullEnv, DSQL_ENDPOINT: undefined, COGNITO_CLIENT_SECRET: undefined };
    const checks = await runHealthChecks({ env, pingDb: async () => {} });
    expect(isHealthy(checks)).toBe(false);
    const config = checks.find((c) => c.name === "config")!;
    expect(config.ok).toBe(false);
    expect(config.detail).toContain("DSQL_ENDPOINT");
    expect(config.detail).toContain("COGNITO_CLIENT_SECRET");
  });

  // Serverless Phase 1: web and jobs reach the control plane only through Aurora DSQL, and neither
  // function's environment (the dashboard template's) carries DATABASE_URL. Requiring the old
  // variable would fail every deployed health check; not requiring the new one would let a function
  // without an endpoint pass the config check.
  it("requires DSQL_ENDPOINT and no longer DATABASE_URL", () => {
    expect(REQUIRED_ENV).toContain("DSQL_ENDPOINT");
    expect(REQUIRED_ENV).not.toContain("DATABASE_URL");
  });

  it("fails the database check when the ping rejects", async () => {
    const err = Object.assign(new Error("no pg_hba"), { name: "ConnectionError" });
    const checks = await runHealthChecks({ env: fullEnv, pingDb: async () => Promise.reject(err) });
    expect(isHealthy(checks)).toBe(false);
    expect(checks.find((c) => c.name === "database")!.ok).toBe(false);
  });

  it("fails the database check when the ping hangs past the timeout (never hangs the probe)", async () => {
    const checks = await runHealthChecks({
      env: fullEnv,
      pingDb: () => new Promise<void>(() => {}), // never resolves
      timeoutMs: 20,
    });
    expect(checks.find((c) => c.name === "database")!.ok).toBe(false);
  });
});

describe("isHealthy", () => {
  it("is false for an empty check list (never report healthy on no signal)", () => {
    expect(isHealthy([])).toBe(false);
  });
});

// #478. /api/health is unauthenticated by design (the install's smoke check reads it with no
// session), so its RESPONSE must not carry `detail`: that string names missing environment
// variables and names the error a failed database ping threw.
// `detail` stays on the checks: the route puts each FAILED check's `detail` in the
// health_check_failed marker, for the operator reading the log. A metric filter on that marker
// matches on `opsEvent` alone and reads no `detail`, so nothing depends on it. Only the public body
// is narrowed.
describe("publicView", () => {
  it("keeps name and ok, and drops detail", () => {
    expect(
      publicView([
        { name: "config", ok: false, detail: "missing: DSQL_ENDPOINT, COGNITO_CLIENT_SECRET" },
        { name: "database", ok: true },
      ]),
    ).toEqual([
      { name: "config", ok: false },
      { name: "database", ok: true },
    ]);
  });

  it("leaks no env var name for a fully broken deploy", async () => {
    const checks = await runHealthChecks({
      env: {} as NodeJS.ProcessEnv,
      pingDb: async () => {
        throw new Error("connect ECONNREFUSED 10.0.0.1:5432");
      },
    });
    const body = JSON.stringify(publicView(checks));
    for (const secretish of [...REQUIRED_ENV, "ECONNREFUSED", "10.0.0.1"]) {
      expect(body).not.toContain(secretish);
    }
    // Still useful: the caller can see WHICH subsystem is unhealthy, just not its internals.
    expect(body).toContain("config");
    expect(body).toContain("database");
  });

  it("still reports the failure to the operator through the unmodified checks", async () => {
    const checks = await runHealthChecks({ env: {} as NodeJS.ProcessEnv, pingDb: async () => {} });
    expect(checks.find((c) => c.name === "config")?.detail).toContain("DSQL_ENDPOINT");
  });
});

// Serverless Phase 3: the web Lambda receives COGNITO_CLIENT_SECRET_ARN instead of the value, so
// the config check must accept either, and a separate check must prove the secret RESOLVES.
describe("the Cognito secret in the health check (serverless Phase 3)", () => {
  afterEach(() => vi.unstubAllEnvs());
  afterEach(() => vi.useRealTimers());

  const arnEnv = {
    ...fullEnv,
    COGNITO_CLIENT_SECRET: undefined,
    COGNITO_CLIENT_SECRET_ARN:
      "arn:aws:secretsmanager:us-east-1:111122223333:secret:opsybots/dashboard/cognito-client-secret-AbCdEf",
  } as NodeJS.ProcessEnv;

  it("counts COGNITO_CLIENT_SECRET as configured when only its ARN is set, and resolves it", async () => {
    const resolveSecret = vi.fn(async () => "resolved");
    const checks = await runHealthChecks({ env: arnEnv, pingDb: async () => {}, resolveSecret });
    expect(isHealthy(checks)).toBe(true);
    expect(resolveSecret).toHaveBeenCalledWith("COGNITO_CLIENT_SECRET");
  });

  it("still fails config, naming COGNITO_CLIENT_SECRET, when neither the value nor the ARN is set", async () => {
    const env = { ...fullEnv, COGNITO_CLIENT_SECRET: undefined } as NodeJS.ProcessEnv;
    const checks = await runHealthChecks({ env, pingDb: async () => {}, resolveSecret: async () => "x" });
    expect(checks.find((c) => c.name === "config")!.detail).toContain("COGNITO_CLIENT_SECRET");
  });

  it("fails cognito-secret, with only the error's name, when the secret does not resolve", async () => {
    const err = Object.assign(new Error("not authorized to perform secretsmanager:GetSecretValue on arn:x"), {
      name: "SecretUnavailableError",
    });
    const checks = await runHealthChecks({
      env: arnEnv,
      pingDb: async () => {},
      resolveSecret: async () => {
        throw err;
      },
    });
    expect(isHealthy(checks)).toBe(false);
    expect(checks.find((c) => c.name === "cognito-secret")).toEqual({
      name: "cognito-secret",
      ok: false,
      detail: "SecretUnavailableError",
    });
  });

  it("never hangs the probe on a secret read", async () => {
    const checks = await runHealthChecks({
      env: arnEnv,
      pingDb: async () => {},
      resolveSecret: () => new Promise<string>(() => {}),
      secretTimeoutMs: 20,
    });
    expect(checks.find((c) => c.name === "cognito-secret")!.ok).toBe(false);
  });

  it("never carries a resolved value in any check", async () => {
    const checks = await runHealthChecks({
      env: arnEnv,
      pingDb: async () => {},
      resolveSecret: async () => "s3cr3t-cognito-value",
    });
    expect(JSON.stringify(checks)).not.toContain("s3cr3t-cognito-value");
  });

  it("resolves through lib/secrets.ts over the INJECTED env by default, not process.env", async () => {
    vi.stubEnv("COGNITO_CLIENT_SECRET", undefined);
    const checks = await runHealthChecks({ env: fullEnv, pingDb: async () => {} });
    expect(checks.find((c) => c.name === "cognito-secret")!.ok).toBe(true);
  });

  // 3 s is far above a healthy read (tens to a few hundred milliseconds cold) and below the
  // database ping's 5 s bound (spec 5.4 item 5), so a secret read never sets the probe's worst case.
  it("bounds each secret read at 3 seconds", () => {
    expect(SECRET_RESOLVE_TIMEOUT_MS).toBe(3_000);
  });

  // Every prior bound test injects a 20ms secretTimeoutMs/timeoutMs, so a production default of,
  // say, 0 would still pass all of them. This pins the PRODUCTION path (no override) at exactly
  // SECRET_RESOLVE_TIMEOUT_MS, with fake timers so the test itself does not wait 3s.
  it("bounds the cognito-secret probe at SECRET_RESOLVE_TIMEOUT_MS in production, with no secretTimeoutMs override", async () => {
    vi.useFakeTimers();
    let settled = false;
    const promise = runHealthChecks({
      env: arnEnv,
      pingDb: async () => {},
      resolveSecret: () => new Promise<string>(() => {}),
    }).then((checks) => {
      settled = true;
      return checks;
    });

    await vi.advanceTimersByTimeAsync(SECRET_RESOLVE_TIMEOUT_MS - 1);
    expect(settled).toBe(false);

    await vi.advanceTimersByTimeAsync(1);
    const checks = await promise;
    expect(settled).toBe(true);
    expect(checks.find((c) => c.name === "cognito-secret")!.ok).toBe(false);
  });

  // The database ping and the cognito-secret read must run CONCURRENTLY, so the probe's worst
  // case is the slower bound, not their sum. Both hang with an equal explicit bound; serial
  // execution (await the database probe, then start the secret probe) needs twice as long.
  it("runs the database ping and the cognito-secret read concurrently, not serially", async () => {
    vi.useFakeTimers();
    let settled = false;
    const promise = runHealthChecks({
      env: arnEnv,
      pingDb: () => new Promise<void>(() => {}),
      timeoutMs: 100,
      resolveSecret: () => new Promise<string>(() => {}),
      secretTimeoutMs: 100,
    }).then((checks) => {
      settled = true;
      return checks;
    });

    await vi.advanceTimersByTimeAsync(100);
    const checks = await promise;
    expect(settled).toBe(true);
    expect(checks.find((c) => c.name === "database")!.ok).toBe(false);
    expect(checks.find((c) => c.name === "cognito-secret")!.ok).toBe(false);
  });
});

describe("the database ping budget (serverless Phase 3, spec 5.4 item 5)", () => {
  afterEach(() => vi.useRealTimers());

  it("is 5 seconds", () => {
    expect(DB_PING_TIMEOUT_MS).toBe(5_000);
  });

  it("is what bounds the ping when no timeout is injected", async () => {
    vi.useFakeTimers();
    let settled = false;
    const run = runHealthChecks({ env: fullEnv, pingDb: () => new Promise<void>(() => {}) }).then(
      (checks) => {
        settled = true;
        return checks;
      },
    );
    await vi.advanceTimersByTimeAsync(DB_PING_TIMEOUT_MS - 1);
    expect(settled).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(settled).toBe(true);
    expect((await run).find((c) => c.name === "database")!.ok).toBe(false);
  });

  // A failed check's detail is the error's NAME, and the route puts it in the health_check_failed
  // marker, so a timeout must carry a name of its own: a bare Error reads "Error", which does not
  // tell a slow dependency from one that refused (the incident response runbook, section 4.1).
  it("names a timed-out database ping and a timed-out secret read TimeoutError in their detail", async () => {
    vi.useFakeTimers();
    const run = runHealthChecks({
      env: fullEnv,
      pingDb: () => new Promise<void>(() => {}),
      resolveSecret: () => new Promise<string>(() => {}),
    });
    await vi.advanceTimersByTimeAsync(DB_PING_TIMEOUT_MS);
    const checks = await run;
    expect(checks.find((c) => c.name === "database")).toEqual({
      name: "database",
      ok: false,
      detail: "TimeoutError",
    });
    expect(checks.find((c) => c.name === "cognito-secret")).toEqual({
      name: "cognito-secret",
      ok: false,
      detail: "TimeoutError",
    });
  });
});
