// SPDX-License-Identifier: Apache-2.0
/**
 * Real dependency checks for /api/health. The route is the install's smoke check target, so a
 * constant "ok" would let a fully broken app (no DB, missing secrets) pass it. These
 * checks make the probe assert what the app actually needs. (#174)
 */

import { getSecret, isSecretName, secretSource, type ResolveSecret } from "@/lib/secrets";

export type HealthCheck = { name: string; ok: boolean; detail?: string };

/** What a check looks like to an ANONYMOUS caller: the subsystem and whether it is up. */
export type PublicHealthCheck = { name: string; ok: boolean };

/**
 * Narrow checks for the public response body (#478).
 *
 * `/api/health` is unauthenticated by design: the install's smoke check (lib/install/smoke.ts)
 * reads it with no session. `detail` is written for an operator, not for the
 * internet. It names missing environment variables (`missing: DSQL_ENDPOINT, COGNITO_CLIENT_SECRET`)
 * and names the error a failed database ping threw, so serving it told an anonymous caller exactly
 * which configuration was absent after a deploy and whether the control-plane database was
 * reachable. That is reconnaissance, and specifically it announces the moment an application is
 * least able to absorb probing.
 *
 * `detail` is NOT dropped from the checks themselves: the route puts each FAILED check's `detail` in
 * the health_check_failed marker, for the operator reading the log. A metric filter on that marker
 * matches on `opsEvent` alone and reads no `detail`, so nothing depends on it. Only the response
 * body is narrowed.
 *
 * Nothing that consumes this endpoint needs `detail`: the smoke check reads the status code, and an
 * operator reading the log gets `detail` from the marker.
 */
export function publicView(checks: HealthCheck[]): PublicHealthCheck[] {
  return checks.map(({ name, ok }) => ({ name, ok }));
}

/**
 * Upper bound on the health check's database ping (serverless Phase 3, spec 5.4 item 5).
 *
 * 5 s, up from 2 s. The 2 s budget was sized for a warm ECS container whose pool already held a
 * connection. A cold web Lambda has none: its first ping signs an IAM auth token, opens TLS to
 * Aurora DSQL and authenticates before `select 1` runs, so a 2 s bound answered a spurious 503 on
 * the first request after a cold start.
 *
 * This does NOT bound the whole request: a cold web Lambda spends its init before this timer
 * starts. A slow cold probe is a failed attempt, and the install's smoke check retries it, on an
 * instance that is now warm.
 */
export const DB_PING_TIMEOUT_MS = 5_000;

export interface HealthDeps {
  /** Environment to check required config against (injected for testability). */
  env: NodeJS.ProcessEnv;
  /** Resolves if the control-plane DB is reachable, rejects/hangs otherwise. */
  pingDb: () => Promise<void>;
  /** Upper bound on the DB ping so an unreachable DB can't hang the probe. Default DB_PING_TIMEOUT_MS. */
  timeoutMs?: number;
  /**
   * Resolves a secret's value. Defaults to lib/secrets.ts getSecret over `env` above: an injected
   * value in local development, a Secrets Manager read by ARN on the web Lambda (serverless Phase 3).
   */
  resolveSecret?: ResolveSecret;
  /** Upper bound on each secret read. Default SECRET_RESOLVE_TIMEOUT_MS. */
  secretTimeoutMs?: number;
}

/**
 * Upper bound on resolving one secret in the health check (serverless Phase 3).
 *
 * An injected value (local development) resolves at once. On the web Lambda a cold instance's first read
 * builds a Secrets Manager client and calls GetSecretValue (tens to a few hundred milliseconds), and
 * Powertools then serves it from a 5-minute cache. 3 s is far above a healthy read; the reads run
 * alongside the database ping and stay below its bound (DB_PING_TIMEOUT_MS), so a secret read never
 * sets the probe's worst case. The probe as a whole can still outlast the 5 s database bound on a
 * cold web Lambda with a slow database, since the init runs before these timers start; the smoke
 * check (lib/install/smoke.ts) gives each request SMOKE_REQUEST_TIMEOUT_MS (10 s) and retries a
 * failed one.
 */
export const SECRET_RESOLVE_TIMEOUT_MS = 3_000;

/**
 * Env vars without which the deployed app is broken on every request (auth + tenancy + tenancy
 * crypto).
 *
 * DSQL_ENDPOINT, not DATABASE_URL (serverless Phase 1): production reaches the control plane only
 * through Aurora DSQL, and getDb() throws under NODE_ENV=production without it. Local development
 * against Docker Postgres sets DATABASE_URL instead, so /api/health reports `config` failed there.
 * That is accepted: the probe exists for the install's smoke check, and nothing local reads it.
 *
 * COGNITO_CLIENT_SECRET counts as configured when EITHER its value or COGNITO_CLIENT_SECRET_ARN is
 * set (lib/secrets.ts secretSource), because the web Lambda receives only the ARN (serverless
 * Phase 3). Whether it actually RESOLVES is the separate cognito-secret check.
 */
export const REQUIRED_ENV = [
  "DSQL_ENDPOINT",
  "CONTROL_PLANE_KMS_KEY_ARN",
  "COGNITO_REGION",
  "COGNITO_USER_POOL_ID",
  "COGNITO_CLIENT_ID",
  "COGNITO_CLIENT_SECRET",
] as const;

/**
 * Rejects after `ms` with an error NAMED TimeoutError. A failed check's detail is the error's name
 * (probe, below), so a timed-out database ping or secret read reads `TimeoutError` in the
 * health_check_failed marker, not a bare `Error`: that is how a responder tells a slow dependency
 * from one that refused.
 */
function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      const err = new Error(`timed out after ${ms}ms`);
      err.name = "TimeoutError";
      reject(err);
    }, ms);
    p.then(
      (v) => {
        clearTimeout(timer);
        resolve(v);
      },
      (e) => {
        clearTimeout(timer);
        reject(e);
      },
    );
  });
}

export async function runHealthChecks(deps: HealthDeps): Promise<HealthCheck[]> {
  const checks: HealthCheck[] = [];

  const missing = REQUIRED_ENV.filter((k) =>
    isSecretName(k) ? secretSource(k, deps.env) === "missing" : !deps.env[k],
  );
  checks.push(
    missing.length === 0
      ? { name: "config", ok: true }
      : { name: "config", ok: false, detail: `missing: ${missing.join(", ")}` },
  );

  const resolveSecret: ResolveSecret = deps.resolveSecret ?? ((name) => getSecret(name, deps.env));
  // Run together, so the probe's worst case is the slower of the two bounds, not their sum.
  const [database, cognitoSecret] = await Promise.all([
    probe("database", () => withTimeout(deps.pingDb(), deps.timeoutMs ?? DB_PING_TIMEOUT_MS)),
    // FATAL: without the Cognito app client secret nobody can sign in or refresh a session.
    probe("cognito-secret", () =>
      withTimeout(
        resolveSecret("COGNITO_CLIENT_SECRET"),
        deps.secretTimeoutMs ?? SECRET_RESOLVE_TIMEOUT_MS,
      ),
    ),
  ]);
  checks.push(database, cognitoSecret);

  return checks;
}

/**
 * Run one check. A failure's detail is the error's NAME, for the operator, and "unreachable" when
 * there is no name to give (a thrown non-Error, or an Error whose name is empty). Never the message:
 * the route puts this detail in the health_check_failed marker, and a driver's or SDK's message can
 * carry a host, an address or an ARN. A resolved value is discarded here and never reaches a check.
 */
async function probe(name: string, run: () => Promise<unknown>): Promise<HealthCheck> {
  try {
    await run();
    return { name, ok: true };
  } catch (e) {
    return { name, ok: false, detail: (e instanceof Error && e.name) || "unreachable" };
  }
}

/** Healthy = at least one check ran and every check passed. Empty list is never healthy. */
export function isHealthy(checks: HealthCheck[]): boolean {
  return checks.length > 0 && checks.every((c) => c.ok);
}
