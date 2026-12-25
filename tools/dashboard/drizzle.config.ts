// SPDX-License-Identifier: Apache-2.0
import { defineConfig } from "drizzle-kit";

export default defineConfig({
  schema: "./lib/tenancy/schema.ts",
  out: "./drizzle",
  dialect: "postgresql",
  breakpoints: true,
});
