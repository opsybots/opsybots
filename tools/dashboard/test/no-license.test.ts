// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DASHBOARD_ROOT, toDashboardRelative, walkAnyScriptExtension } from "./source-scan";

/**
 * The dashboard is free from v2.0.0 (open source v2 design, section 3): no license, no account limit
 * and no checkout. This keeps any of them from coming back by accident. It reads every script file that
 * is not a test, the package file and the install template, and refuses the word "license" or "Stripe"
 * outside the few lines named below.
 */

// Spelled by case, not with the i flag: "stripEmDash" is not Stripe.
const REFUSED = /[Ll]icen[sc]|LICEN[SC]|[Ss]tripe|STRIPE/;

/** File and the exact text of each line that may still say it, and why. */
const ALLOWED: readonly { file: string; line: RegExp; why: string }[] = [
  { file: "next.config.ts", line: /versions before v2\.0\.0 had for a license/, why: "the redirects' comment" },
  { file: "next.config.ts", line: /^\{ source: "(\/settings)?\/license", destination: "\/(settings)?", permanent: false \},$/, why: "old bookmarks" },
  { file: "lib/install/prepare.ts", line: /that took a LicenseKey carries one in its old properties, and it is not read\./, why: "what an update from v1.8.0 sends" },
  { file: "lib/updates/dashboard-stack.ts", line: /There are two exceptions\. v2\.0\.0 dropped LicenseKey\./, why: "an exception to the shipped-parameter rule" },
  { file: "lib/tenancy/schema.ts", line: /installed_?licenses|The licenses an install held|finds its license, and|by the license check-in/i, why: "the table stays, for a rollback to v1.8.0" },
  { file: "lib/tenancy/dsql.integration.ts", line: /^"installed_licenses",$/, why: "the same table, in the live test's reset" },
  { file: "package.json", line: /^"license": "Apache-2\.0",$/, why: "the source code's own license" },
  { file: "lib/audit/actions.ts", line: /license\.installed|took a license, and an admin/, why: "rows already in an install's activity log" },
  { file: "lib/audit/actions.ts", line: /^\| "license"$/, why: "those rows' target type" },
  { file: "lib/audit/activity-view.ts", line: /license\.installed|\(no license pasted yet\)|installed a license for/, why: "the wording of those rows" },
];

interface Hit {
  file: string;
  text: string;
}

const TEMPLATE = join(DASHBOARD_ROOT, "../../cloudformation/opsybots-dashboard.yaml");

/** Each line of `source` that says a refused word and is not one of the lines above. */
function refused(file: string, source: string): Hit[] {
  return source
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => REFUSED.test(line) && !/^(\/\/|#) SPDX-License-Identifier:/.test(line))
    .filter((line) => !ALLOWED.some((a) => a.file === file && a.line.test(line)))
    .map((text) => ({ file, text }));
}

function sources(): string[] {
  const files: string[] = [];
  walkAnyScriptExtension(DASHBOARD_ROOT, files);
  return [...files.filter((f) => !toDashboardRelative(f).startsWith("test/")), join(DASHBOARD_ROOT, "package.json"), TEMPLATE];
}

describe("the dashboard has no license", () => {
  it("reads the real tree", () => {
    const files = sources().map(toDashboardRelative);
    for (const file of ["lib/entitlement/guard.ts", "app/(app)/layout.tsx", "scripts/lambda-install.ts", "package.json", toDashboardRelative(TEMPLATE)]) {
      expect(files).toContain(file);
    }
    expect(files.length).toBeGreaterThan(300);
  });

  it("no source file mentions a license or Stripe, outside the lines this test names", () => {
    expect(sources().flatMap((f) => refused(toDashboardRelative(f), readFileSync(f, "utf8")))).toEqual([]);
  });

  it("every line this test names is still there", () => {
    for (const { file, line, why } of ALLOWED) {
      const lines = readFileSync(join(DASHBOARD_ROOT, file), "utf8").split("\n").map((l) => l.trim());
      expect(lines.some((l) => line.test(l)), `${file}: ${why}`).toBe(true);
    }
  });

  it("catches one that comes back", () => {
    const bad = 'import { licenseEntitlement } from "@/lib/license/entitlement";';
    expect(refused("lib/entitlement/guard.ts", `// SPDX-License-Identifier: X\n${bad}\n`)).toEqual([
      { file: "lib/entitlement/guard.ts", text: bad },
    ]);
    expect(refused("package.json", '    "stripe": "19.0.0",')).toHaveLength(1);
    // A line allowed in one file is not allowed in another.
    expect(refused("lib/mcp/server.ts", '{ source: "/license", destination: "/", permanent: false },')).toHaveLength(1);
  });
});
