// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  hasLeadingUseServerDirective,
  intrinsicRootPathAttributes,
  rootPathCalls,
  rootPathMetadataIcons,
  rootPathNewUrl,
  directCookieWrites,
  documentCookieWrites,
} from "./source-scan";

// The shapes hasLeadingUseServerDirective's docblock describes: the three that once slipped past a
// first-character check (a false negative drops a real action file out of the audit gate
// silently), and the two false positives it must keep rejecting.
const DIRECTIVE_CASES: Array<[src: string, expected: boolean]> = [
  ['"use server";\nexport async function a() {}\n', true],
  ['// a comment\n"use server";\n', true],
  ['\n\n"use server";\n', true],
  ['"use strict";\n"use server";\n', true],
  ["/* block */ 'use server'\n", true],
  ['import x from "y";\n"use server";\n', false],
  ['export default function P() { return <form action={async () => { "use server"; }} />; }\n', false],
  ['/**\n * Never "use server" here.\n */\nexport function f() {}\n', false],
];

describe("hasLeadingUseServerDirective", () => {
  it.each(DIRECTIVE_CASES)("%j is %s", (src, expected) => {
    expect(hasLeadingUseServerDirective(src)).toBe(expected);
  });
});

// Customer-edition C spec 4.6: the basePath drift gate's readers. Each reads raw source text,
// comments included, so a comment that quotes a forbidden shape fails too: reword the comment.
describe("intrinsicRootPathAttributes", () => {
  it("finds a root-relative href, src or action on a, img, form, link and script", () => {
    const src = [
      `<a href="/findings">x</a>`,
      `<img alt="" src='/brand/x.svg' />`,
      `<form action={"/api/x"} method="post">`,
      "<a href={`/agents/${id}/runs`}>",
      `<link rel="icon" href="/favicon.ico">`,
      `<script src="/x.js"></script>`,
    ].join("\n");
    expect(intrinsicRootPathAttributes(src).map((h) => h.kind)).toEqual([
      "<a href>",
      "<img src>",
      "<form action>",
      "<a href>",
      "<link href>",
      "<script src>",
    ]);
  });

  it("reads a tag across lines and past an arrow function in an attribute", () => {
    const src = `<a\n  onClick={() => go()}\n  className="x"\n  href="/practices"\n>`;
    expect(intrinsicRootPathAttributes(src).map((h) => h.kind)).toEqual(["<a href>"]);
  });

  it("ignores Next's own Link, a protocol-relative or absolute URL, and an expression", () => {
    const src = [
      `<Link href="/findings">`,
      `<a href="//cdn.example/x">`,
      `<a href="https://opsybots.com/pricing">`,
      `<a href={appPath("/findings")}>`,
      `<a href={exportHref}>`,
      `<a data-href="/x">`,
    ].join("\n");
    expect(intrinsicRootPathAttributes(src)).toEqual([]);
  });

  it("refuses a tag it cannot read to its end", () => {
    expect(() => intrinsicRootPathAttributes(`<a href={x`)).toThrow(/never closes/);
  });

  it("reads a whole attribute expression, not only a literal at its start", () => {
    const src = [
      `<a href={c ? "/a" : "/b"}>`,
      `<img src={x ?? "/brand/x.png"} alt="">`,
      `<a href={("/x")}>`,
    ].join("\n");
    expect(intrinsicRootPathAttributes(src).map((h) => h.kind)).toEqual(["<a href>", "<img src>", "<a href>"]);
  });

  it("accepts an expression whose every root path sits inside appPath or appUrl", () => {
    const src = [
      `<a href={c ? appPath("/a") : appPath("/b")}>`,
      "<a href={appPath(`/agents/${id}`)}>",
      `<a href={appUrl("/x", base)}>`,
      "<a href={appPath(`/a/${f(\"x\")}`)}>",
    ].join("\n");
    expect(intrinsicRootPathAttributes(src)).toEqual([]);
  });

  it("still finds a bare root literal beside an appPath call in one expression", () => {
    expect(intrinsicRootPathAttributes(`<a href={c ? appPath("/a") : "/b"}>`).map((h) => h.kind)).toEqual(["<a href>"]);
  });
});

describe("rootPathCalls", () => {
  it("finds fetch and sendBeacon with a root-relative literal", () => {
    const src = `fetch("/api/x"); navigator.sendBeacon('/api/y', b); fetch(\`/api/\${z}\`);`;
    expect(rootPathCalls(src).map((h) => h.kind)).toEqual(["fetch()", "sendBeacon()", "fetch()"]);
  });

  it("ignores a variable, a helper call and an absolute URL", () => {
    expect(rootPathCalls(`fetch(url); fetch(appPath("/x")); fetch("https://x.example/y");`)).toEqual([]);
  });

  it("finds a call with a space before the parenthesis or a type argument", () => {
    expect(rootPathCalls(`fetch ("/x");`).map((h) => h.kind)).toEqual(["fetch()"]);
    expect(rootPathCalls(`fetch<T>("/x");`).map((h) => h.kind)).toEqual(["fetch()"]);
    expect(rootPathCalls(`fetch<Foo<Bar>> ("/x");`).map((h) => h.kind)).toEqual(["fetch()"]);
  });

  it("finds new Request with a root-relative literal and ignores one without", () => {
    expect(rootPathCalls(`new Request("/x")`).map((h) => h.kind)).toEqual(["new Request()"]);
    expect(rootPathCalls("new Request(`/x/${id}`, init)").map((h) => h.kind)).toEqual(["new Request()"]);
    expect(rootPathCalls(`new Request(request.url); new Request("https://x.example/y");`)).toEqual([]);
  });

  it("ignores a name that only ends in fetch", () => {
    expect(rootPathCalls(`router.prefetch("/x"); refetch("/y");`)).toEqual([]);
  });
});

describe("rootPathMetadataIcons", () => {
  it("finds a root-relative icon in a metadata export", () => {
    const src = `export const metadata = { icons: { icon: [{ url: "/brand/a.png" }], shortcut: ["/brand/a.ico"] } };`;
    // The `icon: [{` entry opens an object, not a literal, so it is the url and the shortcut that are read.
    expect(rootPathMetadataIcons(src).map((h) => h.kind)).toEqual(["metadata url", "metadata shortcut"]);
  });

  it("ignores appPath and files with no metadata export", () => {
    expect(rootPathMetadataIcons(`export const metadata = { icons: { shortcut: [appPath("/a.ico")] } };`)).toEqual([]);
    expect(rootPathMetadataIcons(`const x = { url: "/brand/a.png" };`)).toEqual([]);
  });
});

describe("rootPathNewUrl", () => {
  it("finds new URL with a root literal resolved against a base that may carry a path", () => {
    const src = [
      `new URL("/login", authRedirectBase(request))`,
      `new URL('/x', process.env.APP_BASE_URL)`,
      "new URL(`/y`, appUrl(\"/\"))",
    ].join("\n");
    const kind = "new URL(root, base)";
    expect(rootPathNewUrl(src).map((h) => h.kind)).toEqual([kind, kind, kind]);
    // The kind is the same for every hit, so the planted lines say which shapes were read.
    expect(rootPathNewUrl(src).map((h) => h.text)).toEqual(src.split("\n"));
  });

  it("ignores new URL(appUrl(...)) and a request-relative URL", () => {
    expect(rootPathNewUrl(`new URL(appUrl("/login", base)); new URL(request.url)`)).toEqual([]);
  });

  it("finds a root literal resolved against ANY second argument, a variable included", () => {
    const src = [
      `new URL("/login", base)`,
      `new URL('/x', request.url)`,
      "new URL(`/y`, window.location.origin)",
      `new URL( "/z" ,base )`,
    ].join("\n");
    const kind = "new URL(root, base)";
    expect(rootPathNewUrl(src).map((h) => h.kind)).toEqual([kind, kind, kind, kind]);
    expect(rootPathNewUrl(src).map((h) => h.text)).toEqual(src.split("\n"));
  });

  it("ignores a root literal with no base, and a non-literal first argument", () => {
    expect(rootPathNewUrl(`new URL("/x"); new URL(path, base); new URL("https://x.example/y", base);`)).toEqual([]);
  });
});

describe("directCookieWrites", () => {
  it("finds set and delete on a Next cookie store and on a response's cookies", () => {
    const src = [
      `import { cookies } from "next/headers";`,
      `const store = await cookies();`,
      `store.set("a", "b", { path: "/" });`,
      `store.delete("a");`,
      `(await cookies()).delete("c");`,
      `res.cookies.set("d", "e");`,
    ].join("\n");
    // Store writes come first, then the (await cookies()) one, then the response's cookies.
    expect(directCookieWrites(src).map((h) => h.kind)).toEqual([
      "cookie store .set()",
      "cookie store .delete()",
      "cookie store .delete()",
      ".cookies.set()",
    ]);
  });

  it("ignores reads, the helpers, and .set on things that are not cookie stores", () => {
    const src = [
      `import { cookies } from "next/headers";`,
      `const store = await cookies();`,
      `store.get("a");`,
      `setAppCookie(store, "a", "b", o);`,
      `deleteAppCookie(store, "a");`,
      `params.set("x", "y");`,
    ].join("\n");
    expect(directCookieWrites(src)).toEqual([]);
  });

  it("finds set and delete on a store passed as a typed parameter, with no next/headers import", () => {
    const src = [
      `export function put(store: CookieStore, n: string) { store.set(n, "v"); }`,
      `export function drop(jar?: ReadonlyRequestCookies) { jar?.delete("a"); }`,
      `function two(a: RequestCookies, b: ResponseCookies) { a.set("x", "y"); b.delete("z"); }`,
    ].join("\n");
    expect(directCookieWrites(src).map((h) => h.kind)).toEqual([
      "cookie store .set()",
      "cookie store .delete()",
      "cookie store .set()",
      "cookie store .delete()",
    ]);
  });

  it("finds a write on a store bound with a type annotation, var, or parentheses", () => {
    const head = `import { cookies } from "next/headers";\n`;
    const kinds = (src: string) => directCookieWrites(head + src).map((h) => h.kind);
    expect(kinds(`const s: CookieStore = await cookies(); s.delete("a");`)).toEqual(["cookie store .delete()"]);
    expect(kinds(`var v = await cookies(); v.set("a", "b");`)).toEqual(["cookie store .set()"]);
    expect(kinds(`const c = (await cookies()); c.set("a", "b");`)).toEqual(["cookie store .set()"]);
    expect(kinds(`let t: Awaited<ReturnType<typeof cookies>> = await cookies(); t.delete("a");`)).toEqual([
      "cookie store .delete()",
    ]);
  });

  // Every one of these compiles, and each would write the cookie at Next's default path of "/".
  it("finds a write through optional chaining, a non-null assertion or spacing", () => {
    const head = `import { cookies } from "next/headers";\n`;
    const kinds = (src: string) => directCookieWrites(src).map((h) => h.kind);
    expect(kinds(`function f(jar: CookieStore) { jar!.set("a", "b"); }`)).toEqual(["cookie store .set()"]);
    expect(kinds(`function f(jar?: CookieStore) { jar?.delete("a"); }`)).toEqual(["cookie store .delete()"]);
    expect(kinds(head + `const s = await cookies(); s.set ("a", "b");`)).toEqual(["cookie store .set()"]);
    expect(kinds(head + `const s = await cookies(); s . delete ("a");`)).toEqual(["cookie store .delete()"]);
    expect(kinds(`res.cookies?.set("a", "b");`)).toEqual([".cookies.set()"]);
    expect(kinds(`res.cookies .delete("a");`)).toEqual([".cookies.delete()"]);
    expect(kinds(`res.cookies!.set("a", "b");`)).toEqual([".cookies.set()"]);
    expect(kinds(head + `(await cookies())?.delete("a");`)).toEqual(["cookie store .delete()"]);
    expect(kinds(head + `(await cookies()) .set("a", "b");`)).toEqual(["cookie store .set()"]);
  });

  it("finds a write on a parameter typed through typeof cookies, with no next/headers import", () => {
    const src = `function f(store: Awaited<ReturnType<typeof cookies>>) { store.set("a", "b"); }`;
    expect(directCookieWrites(src).map((h) => h.kind)).toEqual(["cookie store .set()"]);
    const optional = `function g(jar?: Awaited<ReturnType<typeof cookies>>, n = 1) { jar?.delete("a"); }`;
    expect(directCookieWrites(optional).map((h) => h.kind)).toEqual(["cookie store .delete()"]);
  });

  // The annotation read stops at a comma, so a neighbouring parameter is not swept in.
  it("does not treat a name annotated with something else as a store", () => {
    expect(directCookieWrites(`function f(a: Foo, b: typeof cookies) { a.set("x"); }`)).toEqual([]);
  });

  it("ignores .get and .has on a typed store", () => {
    const src = `function r(store: CookieStore, jar?: ReadonlyRequestCookies) { return [store.get("a"), jar?.get("b"), jar.has("c"), res.cookies?.get("d")]; }`;
    expect(directCookieWrites(src)).toEqual([]);
  });
});

describe("documentCookieWrites", () => {
  it("finds a document.cookie write whose Path is not built from appPath", () => {
    expect(documentCookieWrites("document.cookie = `a=b; Path=/; SameSite=Lax`;")).toHaveLength(1);
    expect(documentCookieWrites('document.cookie = "a=b";')).toHaveLength(1);
  });

  it("accepts Path=${appPath(\"/\")}", () => {
    expect(documentCookieWrites('document.cookie = `a=b; Path=${appPath("/")}; SameSite=Lax`;')).toEqual([]);
  });

  it("accepts a builder call only when the same file holds the appPath form", () => {
    const builder = 'function cookieFor(n) { return `${n}=1; Path=${appPath("/")}`; }';
    expect(documentCookieWrites(`${builder}\ndocument.cookie = cookieFor("a");`)).toEqual([]);
    expect(documentCookieWrites('document.cookie = cookieFor("a");')).toHaveLength(1);
  });
});
