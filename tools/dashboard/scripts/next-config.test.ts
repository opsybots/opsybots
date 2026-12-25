// SPDX-License-Identifier: Apache-2.0
import { afterEach, describe, it, expect, vi } from "vitest";

/**
 * next.config.ts's deploymentId (serverless Phase 3, spec 5.3; non-goals: skew handling). The
 * release build (tools/release/build-inside.sh) sets NEXT_DEPLOYMENT_ID to the release tag with
 * dots as hyphens, and dashboard-ci.yml's build check to dashboard-ci-<run id>, so a browser tab
 * still holding the previous release's client hard-reloads instead of posting a Server Action the
 * new server does not know. A local `next build` leaves it unset.
 *
 * The config reads the variable when the module is evaluated, so each case re-imports it fresh.
 */
async function loadConfig() {
  vi.resetModules();
  return (await import("../next.config")).default;
}

describe("next.config.ts deploymentId", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("is the build's NEXT_DEPLOYMENT_ID when one is set", async () => {
    vi.stubEnv("NEXT_DEPLOYMENT_ID", "git-abc1234");
    expect((await loadConfig()).deploymentId).toBe("git-abc1234");
  });

  it("is absent when NEXT_DEPLOYMENT_ID is unset, as in a local build", async () => {
    vi.stubEnv("NEXT_DEPLOYMENT_ID", undefined);
    expect((await loadConfig()).deploymentId).toBeUndefined();
  });

  it("is absent, never an empty string, when NEXT_DEPLOYMENT_ID is empty", async () => {
    vi.stubEnv("NEXT_DEPLOYMENT_ID", "");
    expect((await loadConfig()).deploymentId).toBeUndefined();
  });
});

// Customer-edition release engineering spec 4.8: two builds of a release agree on the build id.
// Next 16.3.4 calls generateBuildId only while deploymentId is unset (both real builds set it, and
// then Next uses one fixed id: scripts/opennext-bundle.test.ts pins the bundle's); for a Next that
// calls it again, the build returns its deployment id, the release tag with dots as hyphens
// (tools/release/build-inside.sh).
describe("next.config.ts generateBuildId", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("is the deployment id, the release tag with dots as hyphens", async () => {
    vi.stubEnv("NEXT_DEPLOYMENT_ID", "v0-36-0");
    expect(await (await loadConfig()).generateBuildId?.()).toBe("v0-36-0");
  });

  it("is null with no deployment id, as in a local build", async () => {
    vi.stubEnv("NEXT_DEPLOYMENT_ID", "");
    expect(await (await loadConfig()).generateBuildId?.()).toBeNull();
  });
});

describe("next.config.ts serverActions", () => {
  // Server Actions compare the browser's Origin with the host the request arrived for, reading
  // x-forwarded-host first. The API Gateway converter drops any x-forwarded-host and sets Host from
  // API Gateway, so the check already sees the host the browser used. The allowedOrigins list
  // existed only for the ECS web service, whose load balancer received each request under its own
  // Host with no x-forwarded-host; serverless Phase 4 R2 deleted that service. Any entry now would
  // only widen what the CSRF check accepts.
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("admits no extra origins (allowedOrigins is unset)", async () => {
    // As in the OpenNext build, which sets NEXT_DEPLOYMENT_ID: an allowedOrigins gated on it
    // would otherwise never be seen here.
    vi.stubEnv("NEXT_DEPLOYMENT_ID", "git-abc1234");
    expect((await loadConfig()).experimental?.serverActions?.allowedOrigins).toBeUndefined();
  });
});

// Customer-edition C spec 4.1: the build is served on API Gateway stage "app", so its base path is
// /app, fixed in this file and read from no variable.
describe("next.config.ts base path", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("is /app, and inlines no environment", async () => {
    const c = await loadConfig();
    expect(c.basePath).toBe("/app");
    expect(c.env).toBeUndefined();
  });

  // API Gateway never routes `/` in an install, so only `pnpm dev` at localhost:3030 is ever asked
  // for it. basePath: false is what keeps the rule on the bare `/`: without it Next's processRoutes
  // puts /app in front of the source too, so the rule would catch `/app` itself and redirect it to
  // `/app/app`.
  it("sends the bare root to /app, and the two pages a license once had somewhere useful", async () => {
    const c = await loadConfig();
    expect(await c.redirects?.()).toEqual([
      { source: "/", destination: "/app", basePath: false, permanent: false },
      { source: "/license", destination: "/", permanent: false },
      { source: "/settings/license", destination: "/settings", permanent: false },
    ]);
  });

  // Next 16.4's `next dev` writes an untracked AGENTS.md into tools/dashboard whenever it detects an
  // AI coding agent, unless this is false (node_modules/next/dist/server/config-schema.js).
  it("turns off the dev server's generated agent rules file", async () => {
    expect((await loadConfig()).agentRules).toBe(false);
  });

  // Decision 6: nothing posts near 1 MB, and Lambda's 6 MB request quota caps a body at about 4 MB
  // anyway, after API Gateway's base64. lib/tenancy/dsql-compat.test.ts pins the value too.
  it("keeps the 1 MB Server Action body limit", async () => {
    expect((await loadConfig()).experimental?.serverActions?.bodySizeLimit).toBe("1mb");
  });

  // Next writes experimental.cpus into .next/required-server-files.json, so an unpinned value
  // makes the server bundle depend on the build machine's CPU count, and a reproduction of a
  // release on a different machine fails on that one value.
  it("pins the build's cpus to 1", async () => {
    expect((await loadConfig()).experimental?.cpus).toBe(1);
  });

  // Decision 4: the security headers come from the customer wrapper, never from headers(), which
  // OpenNext skips for the proxy's redirects and its error fallbacks.
  it("sets no headers()", async () => {
    expect((await loadConfig()).headers).toBeUndefined();
  });
});
