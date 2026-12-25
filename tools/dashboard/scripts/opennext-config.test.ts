// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import config from "../open-next.api-gateway.config";

/**
 * The one part of open-next.api-gateway.config.ts that runs third-party code during the build.
 * OpenNext always bundles an image-optimization function (it has had no switch for it since 4.1.5,
 * still true at the pinned 4.1.8), and to do it runs `npm install` of sharp from the public
 * registry, outside pnpm-lock.yaml (build/installDeps.js, execSync). Nothing deploys that function
 * (spec 3: no image optimization), so the install is pinned to the version OpenNext would pick
 * anyway and run with --ignore-scripts, so no package's install script executes on the build
 * machine.
 */
describe("open-next.api-gateway.config.ts image-optimization install", () => {
  it("pins the sharp version the build installs", () => {
    expect(config.imageOptimization.install.packages).toEqual(["sharp@0.35.4"]);
  });

  it("installs it with --ignore-scripts, so no package code runs during the build", () => {
    // An exact match, not toContain: npm takes the LAST occurrence of a flag, so an appended
    // "--no-ignore-scripts" would still pass a substring check while turning this guard off.
    expect(config.imageOptimization.install.additionalArgs.split(/\s+/)).toEqual([
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
    ]);
  });
});

/**
 * Customer-edition C spec 4.2. The configuration has fixed values: OpenNext evaluates it again
 * inside the Lambda at runtime, where a build variable is absent, so a configuration that branched
 * on one would pick the wrong wrapper there (the spike returned 502 on every request that way). The
 * Next build's basePath is fixed in next.config.ts, so buildCommand is a plain `pnpm build` and the
 * wrapper and the basePath cannot disagree.
 */
describe("the OpenNext configuration", () => {
  it("builds with plain pnpm build, which reads no variable for its base path", () => {
    expect(config.buildCommand).toBe("pnpm build");
  });

  it("keeps every cache and queue dummy, and both dangerous switches on", () => {
    // Every route is dynamic, and the default tag cache would write DynamoDB on each of the app's
    // revalidatePath calls.
    expect(config.default.override.incrementalCache).toBe("dummy");
    expect(config.default.override.tagCache).toBe("dummy");
    expect(config.default.override.queue).toBe("dummy");
    expect(config.dangerous).toEqual({ disableIncrementalCache: true, disableTagCache: true });
  });

  // Resolved here with no Next build beside OpenNext, as OpenNext's own build resolves them to read
  // the names, so a static import that reads a Next build as it loads fails here rather than in the
  // build.
  it("resolves the customer build's own wrapper and converter", async () => {
    const wrapper = await (config.default.override.wrapper as () => Promise<{ name: string; supportStreaming: boolean }>)();
    expect(wrapper.name).toBe("opsybots-apigw-streaming");
    expect(wrapper.supportStreaming).toBe(true);
    const converter = await (config.default.override.converter as () => Promise<{ name: string }>)();
    expect(converter.name).toBe("opsybots-apigw-v1");
  });
});
