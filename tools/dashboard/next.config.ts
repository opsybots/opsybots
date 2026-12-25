// SPDX-License-Identifier: Apache-2.0
import path from "node:path";
import type { NextConfig } from "next";
import { API_GATEWAY_BASE_PATH } from "./lib/front-door";

const config: NextConfig = {
  // Standalone output: OpenNext (`pnpm build:lambda:api-gateway`, open-next.api-gateway.config.ts)
  // packages the web function from .next/standalone. OpenNext also forces it through
  // NEXT_PRIVATE_STANDALONE; this line states the dependency for anyone running `next build`
  // directly.
  output: "standalone",
  // The build is served on API Gateway stage "app", on the bare execute-api address and behind a
  // customer domain mapped at /app alike (spec 4.1), so its basePath is /app, fixed here.
  basePath: API_GATEWAY_BASE_PATH,
  // API Gateway never routes `/` in an install, so only `pnpm dev` at localhost:3030 is ever asked
  // for it: send it to the app. basePath: false is what keeps the rule on the bare `/`. Without it
  // Next's processRoutes puts /app in front of the source too, turning it into `/app`, so the rule
  // would catch the app root itself and redirect it to `/app/app`.
  redirects: async () => [
    { source: "/", destination: API_GATEWAY_BASE_PATH, basePath: false, permanent: false },
    // The two pages versions before v2.0.0 had for a license. Someone may have one bookmarked or
    // open while the install updates. Temporary, so no browser remembers them.
    { source: "/license", destination: "/", permanent: false },
    { source: "/settings/license", destination: "/settings", permanent: false },
  ],
  reactStrictMode: true,
  // Stops `next dev` writing an untracked AGENTS.md into the project when it detects an AI agent.
  agentRules: false,
  // Skew protection (serverless Phase 3, spec 5.3): the release build
  // (tools/release/build-inside.sh) sets NEXT_DEPLOYMENT_ID to the release tag with dots as hyphens
  // (v0-36-0), and a CI build check may set its own, so a tab still running the previous release's client hard-reloads
  // instead of posting a Server Action this build does not know. A local build leaves it unset,
  // which means no deployment id. Next 16 also reads the variable on its own; this line states the
  // dependency and turns an empty value into none.
  deploymentId: process.env.NEXT_DEPLOYMENT_ID || undefined,
  // Customer-edition release engineering spec 4.8: two builds of a release agree on the build id.
  // Next 16.3.4 never calls this while deploymentId is set, as it is in both real builds: it uses one
  // fixed id instead (scripts/opennext-bundle.test.ts pins the bundle's). For a Next that calls it
  // again, the build returns its deployment id, the release tag with dots as hyphens (v0-36-0,
  // tools/release/build-inside.sh), and null with none, which keeps Next's own id.
  generateBuildId: async () => process.env.NEXT_DEPLOYMENT_ID || null,
  outputFileTracingRoot: path.resolve(__dirname),
  experimental: {
    // Pinned so a build does not depend on the machine it ran on. Next defaults this to the build
    // machine's CPU count minus one and writes it into .next/required-server-files.json, which
    // ships in the server bundle, so a release built on a 2-vCPU runner (1) and a reproduction on
    // a 10-core laptop (9) differ by this one value. 1 is what the release builds already
    // produced. It also sets the build's worker count, and the dashboard prerenders
    // almost nothing.
    cpus: 1,
    // No allowedOrigins, on purpose (scripts/next-config.test.ts pins it). Server Actions compare
    // the browser's Origin with the host the request arrived for, reading x-forwarded-host first.
    // The API Gateway converter drops any x-forwarded-host and sets Host from API Gateway, so the
    // check sees the host the browser used.
    serverActions: {
      // 1 MB (customer-edition C spec decision 6): nothing posts near it, and Lambda's 6 MB request
      // quota caps a body at about 4 MB anyway, after API Gateway's base64.
      // lib/tenancy/dsql-compat.test.ts pins it.
      bodySizeLimit: "1mb",
    },
  },
};

export default config;
