// SPDX-License-Identifier: Apache-2.0
import type { OpenNextConfig } from "@opennextjs/aws/types/open-next.js";

/**
 * OpenNext build configuration for the customer edition's web function (customer-edition C spec
 * 4.2): the dashboard behind a regional API Gateway REST API with response streaming, on stage
 * "app", with no CloudFront and no Lambda@Edge. It is the only OpenNext configuration, and it states
 * every setting itself.
 *
 * `pnpm build:lambda:api-gateway` (`open-next build --config-path open-next.api-gateway.config.ts`)
 * reads this file, runs `pnpm build` itself through buildCommand, and writes `.open-next/`. Only two
 * parts of that are deployed: `server-functions/default` (the function's zip) and `assets/` (the
 * static files). OpenNext builds only; the infrastructure is cloudformation/opsybots-dashboard.yaml.
 * The build must run on Node 24, the Lambda runtime (spec D4).
 *
 * What it sets:
 *
 * - buildCommand is a plain `pnpm build`: next.config.ts fixes basePath /app itself, so the base
 *   path never depends on the shell's environment (NEXT_DEPLOYMENT_ID and the Server Actions key
 *   do come from it, by design: tools/release/build-inside.sh sets them);
 * - the wrapper (opennext/apigw-streaming-wrapper.ts): response streaming, gzip and the security
 *   headers;
 * - the converter (opennext/apigw-converter.ts): client IP, Host, forged headers, cookies, path;
 * - incrementalCache, tagCache and queue `dummy`, plus both `dangerous` switches: every route is
 *   dynamic (no ISR, no `unstable_cache`, no `use cache`), and the default tag cache would write
 *   DynamoDB on each of the app's `revalidatePath` calls (serverless Phase 3 spec F6);
 * - left out on purpose: image optimization (no `next/image` anywhere), the warmer, and an external
 *   middleware, so the proxy stays inside the server function. OpenNext still BUILDS an
 *   image-optimization, a revalidation and a warmer function into `.open-next/`; nothing deploys
 *   them;
 * - imageOptimization.install: building that unused image function makes OpenNext run
 *   `npm install sharp` from the public registry, outside pnpm-lock.yaml. OpenNext has had no
 *   switch for it since 4.1.5 (still true at the pinned 4.1.8), so it is pinned to the version
 *   OpenNext would install anyway and run with --ignore-scripts: nothing in the downloaded package
 *   executes on the build machine.
 *
 * NO branches on any variable. OpenNext evaluates this file at build time AND again inside the
 * Lambda, where the build's variables are absent, and resolves the function-valued overrides there;
 * a configuration that branched would pick the wrong wrapper at runtime (spike finding 7: 502 on
 * every request).
 *
 * scripts/opennext-bundle.test.ts checks what this produced.
 */
const config = {
  buildCommand: "pnpm build",
  default: {
    override: {
      wrapper: () => import("./opennext/apigw-streaming-wrapper").then((m) => m.default),
      converter: () => import("./opennext/apigw-converter").then((m) => m.default),
      incrementalCache: "dummy",
      tagCache: "dummy",
      queue: "dummy",
    },
  },
  dangerous: {
    disableIncrementalCache: true,
    disableTagCache: true,
  },
  imageOptimization: {
    install: {
      packages: ["sharp@0.35.4"],
      additionalArgs: "--ignore-scripts --no-audit --no-fund",
    },
  },
} satisfies OpenNextConfig;

export default config;
