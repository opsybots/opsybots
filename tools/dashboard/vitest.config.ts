// SPDX-License-Identifier: Apache-2.0
import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

const r = (p: string) => fileURLToPath(new URL(p, import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      "@": r("."),
      "server-only": r("./test/server-only-stub.ts"),
    },
  },
  // Next 16 sets tsconfig's `jsx` to "react-jsx", rewriting the file to do it, so esbuild would
  // now infer the automatic runtime on its own. Pinned anyway, to keep the suite's JSX transform
  // independent of a file the framework edits: under the old "preserve" setting esbuild fell back
  // to the classic runtime and every test importing a component died on "React is not defined"
  // (#188). Only .tsx/.jsx files are affected.
  esbuild: { jsx: "automatic" },
  test: {
    environment: "node",
    // No test may reach AWS with the developer's ambient credentials, so the suite gets fake keys
    // (the default chain stops at the environment), no profile, no config or credentials file and
    // no instance metadata. And every SDK client
    // sends to the discard port on this machine, which refuses at once: a test that forgets to mock
    // a client fails fast instead of calling AWS or hanging to a timeout. A test that needs one of
    // these stubs it itself; test/no-ambient-aws.test.ts proves the pin end to end.
    env: {
      AWS_ACCESS_KEY_ID: "vitest-no-aws",
      AWS_SECRET_ACCESS_KEY: "vitest-no-aws",
      AWS_SESSION_TOKEN: "",
      AWS_PROFILE: "",
      AWS_CONFIG_FILE: "/dev/null",
      AWS_SHARED_CREDENTIALS_FILE: "/dev/null",
      AWS_EC2_METADATA_DISABLED: "true",
      AWS_ENDPOINT_URL: "http://127.0.0.1:9",
    },
    // Builds the pre-migrated PGlite seed ONCE, before any worker starts, so no test file pays
    // initdb (#416). Workers derive the same path from the same migration fingerprint, so nothing
    // is passed between processes.
    globalSetup: ["./lib/tenancy/test/global-setup.ts"],
    include: [
      "lib/**/*.test.ts",
      "app/**/*.test.ts",
      "scripts/**/*.test.ts",
      "components/**/*.test.ts",
      "opennext/**/*.test.ts",
      // test/ holds shared test helpers; source-scan.ts has parsing logic the drift gates rest on,
      // so its own tests sit beside it.
      "test/**/*.test.ts",
    ],
    // OpenNext's converter modules are ESM with extensionless relative imports
    // ("../../utils/stream"), which Node's own loader refuses, so vitest must transform the
    // package itself (customer-edition C spec 2.4 item 12). OpenNext's esbuild bundles them at
    // build time either way; this only affects the tests that import opennext/apigw-converter.ts.
    server: { deps: { inline: [/@opennextjs\/aws/] } },
  },
});
