// SPDX-License-Identifier: Apache-2.0
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it, expect } from "vitest";
import {
  DASHBOARD_ROOT,
  directCookieWrites,
  documentCookieWrites,
  intrinsicRootPathAttributes,
  rootPathCalls,
  rootPathMetadataIcons,
  rootPathNewUrl,
  toDashboardRelative,
  walk,
  type RootPathHit,
} from "@/test/source-scan";

/**
 * The basePath drift gate (customer-edition C spec 4.6). The dashboard is served under /app, and
 * Next adds that only to its own helpers (<Link>, redirect(), router navigation, the proxy's
 * nextUrl, its asset URLs). Every path the app writes by hand goes through appPath (or appUrl for
 * an absolute URL), and every cookie through lib/app-cookies.ts, or a link, a redirect or a cookie
 * loses /app and nothing goes red until someone follows it. This walks app/, components/ and lib/
 * (tests skipped), plus the root proxy.ts and instrumentation files, and fails on each shape
 * test/source-scan.ts's readers find. To fix a failure: wrap the path in appPath, use
 * <Link>, or write the cookie through the helpers.
 */
const COOKIE_HELPERS = "lib/app-cookies.ts";

const files: string[] = [];
for (const dir of ["app", "components", "lib"]) {
  walk(join(DASHBOARD_ROOT, dir), files);
}
// The files Next compiles at the dashboard root, outside those three trees. proxy.ts is where
// Next's usual middleware line, NextResponse.redirect(new URL("/login", request.url)), would be
// pasted, and it would drop /app unseen if the walk stopped short of it.
for (const rootFile of ["proxy.ts", "instrumentation.ts", "instrumentation-client.ts"]) {
  const full = join(DASHBOARD_ROOT, rootFile);
  if (existsSync(full)) files.push(full);
}

/** Every reader over one file's source; `rel` decides the cookie helpers' exemption. */
function scanSource(rel: string, src: string): RootPathHit[] {
  return [
    ...intrinsicRootPathAttributes(src),
    ...rootPathCalls(src),
    ...rootPathMetadataIcons(src),
    ...rootPathNewUrl(src),
    ...(rel === COOKIE_HELPERS ? [] : directCookieWrites(src)),
    ...documentCookieWrites(src),
  ];
}

function scan(file: string): RootPathHit[] {
  return scanSource(toDashboardRelative(file), readFileSync(file, "utf8"));
}

describe("the basePath drift gate", () => {
  it("walks the real tree", () => {
    expect(files.length).toBeGreaterThan(300);
    const rels = files.map(toDashboardRelative);
    expect(rels).toContain("app/layout.tsx");
    // One file from each of the other two walked trees, so dropping "components" or "lib" from the
    // list above cannot leave the count above green.
    expect(rels).toContain("components/sidebar/brand.tsx");
    expect(rels).toContain(COOKIE_HELPERS);
    // The root files outside the three trees: the proxy is where a pasted redirect would drop /app.
    expect(rels).toContain("proxy.ts");
  });

  it("finds no hand-written root path, and no cookie write, outside the helpers", () => {
    const found = files.flatMap((f) => scan(f).map((h) => `${toDashboardRelative(f)}: ${h.kind}: ${h.text}`));
    expect(found).toEqual([]);
  });
});

// The composed scan itself, on planted sources, so a reader dropped from scanSource or a wrong
// exemption cannot leave the gate green while it checks less.
describe("the gate's composed scan", () => {
  const cookieWrite = `import { cookies } from "next/headers";\nconst store = await cookies();\nstore.set("a", "b");`;

  it("runs every reader", () => {
    const planted = [
      `<a href="/x">`,
      `fetch("/api/x")`,
      `export const metadata = { icons: { shortcut: ["/a.ico"] } };`,
      `new URL("/login", process.env.APP_BASE_URL)`,
      cookieWrite,
      'document.cookie = "a=b";',
    ].join("\n");
    // The exact kinds, one per reader: a reader that returns two hits cannot mask another that
    // returns none, which a bare total would let through.
    expect(scanSource("lib/planted.ts", planted).map((h) => h.kind)).toEqual([
      "<a href>",
      "fetch()",
      "metadata shortcut",
      "new URL(root, base)",
      "cookie store .set()",
      "document.cookie",
    ]);
  });

  it("reads the line Next's own middleware docs paste into proxy.ts", () => {
    const pasted = `return NextResponse.redirect(new URL("/login", request.url));`;
    expect(scanSource("proxy.ts", pasted).map((h) => h.kind)).toEqual(["new URL(root, base)"]);
  });

  it("exempts only lib/app-cookies.ts from the cookie-write reader", () => {
    expect(scanSource("lib/app-cookies.ts", cookieWrite)).toEqual([]);
    expect(scanSource("lib/other.ts", cookieWrite)).toHaveLength(1);
  });

  it("reads the real lib/app-cookies.ts, which the exemption exists for", () => {
    // Its helpers take the store as a typed parameter. The cookie reader must see both writes, or the
    // exemption is dead code and the gate would be reading a shape it cannot see anywhere else.
    const src = readFileSync(join(DASHBOARD_ROOT, COOKIE_HELPERS), "utf8");
    expect(directCookieWrites(src).map((h) => h.kind)).toEqual(["cookie store .set()", "cookie store .delete()"]);
    expect(scanSource(COOKIE_HELPERS, src)).toEqual([]);
  });
});
