// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  BRAND_CACHE_CONTROL,
  copyAssets,
  emptyAssets,
  fsAssetSource,
  isSafeAssetPath,
  type AssetSource,
  type AssetStore,
} from "./assets";

const IMMUTABLE = "public,max-age=31536000,immutable";
const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");

function source(files: Record<string, string>, manifestOver?: (entries: object[]) => object[]): AssetSource {
  const entries: object[] = Object.entries(files).map(([path, body]) => ({
    path,
    sha256: sha(Buffer.from(body)),
    contentType: path.endsWith(".js") ? "text/javascript; charset=utf-8" : "image/svg+xml",
    cacheControl: path.startsWith("_next/static/") ? IMMUTABLE : "public,max-age=0,s-maxage=31536000,must-revalidate",
  }));
  return {
    manifest: async () => JSON.stringify({ schema: 1, assets: manifestOver ? manifestOver(entries) : entries }),
    read: async (path) => {
      if (!(path in files)) throw Object.assign(new Error("ENOENT"), { code: "ENOENT" });
      return Buffer.from(files[path]!);
    },
  };
}

function store(existing: string[] = []) {
  const puts: { key: string; contentType: string; cacheControl: string }[] = [];
  const deletes: string[][] = [];
  const s: AssetStore = {
    list: async (prefix) => existing.filter((k) => k.startsWith(prefix)),
    put: async (key, _body, contentType, cacheControl) => {
      puts.push({ key, contentType, cacheControl });
    },
    delete: async (keys) => {
      deletes.push(keys);
    },
  };
  return { s, puts, deletes };
}

const FILES = {
  "_next/static/chunks/app-1a2b.js": "console.log(1)",
  "_next/static/chunks/new-3c4d.js": "console.log(2)",
  "brand/opsybot-mark.svg": "<svg/>",
  BUILD_ID: "v0-38-0",
};

describe("copyAssets (install package spec 4.7)", () => {
  it("copies every served file with the manifest's type, the immutable cache for chunks and an hour for brand/", async () => {
    const { s, puts } = store();
    expect(await copyAssets(source(FILES), s)).toEqual({ written: 3, skipped: 0 });
    expect(puts).toEqual([
      { key: "_next/static/chunks/app-1a2b.js", contentType: "text/javascript; charset=utf-8", cacheControl: IMMUTABLE },
      { key: "_next/static/chunks/new-3c4d.js", contentType: "text/javascript; charset=utf-8", cacheControl: IMMUTABLE },
      { key: "brand/opsybot-mark.svg", contentType: "image/svg+xml", cacheControl: BRAND_CACHE_CONTROL },
    ]);
  });

  it("never copies a file outside _next/static/ and brand/", async () => {
    const { s, puts } = store();
    await copyAssets(source(FILES), s);
    expect(puts.map((p) => p.key)).not.toContain("BUILD_ID");
  });

  it("is additive: skips a chunk already there (its name is its hash) and rewrites brand/", async () => {
    const { s, puts, deletes } = store(["_next/static/chunks/app-1a2b.js", "brand/opsybot-mark.svg", "_next/static/old-9z.js"]);
    expect(await copyAssets(source(FILES), s)).toEqual({ written: 2, skipped: 1 });
    expect(puts.map((p) => p.key)).toEqual(["_next/static/chunks/new-3c4d.js", "brand/opsybot-mark.svg"]);
    expect(deletes).toEqual([]);
  });

  it("refuses a file whose bytes do not match the manifest, before writing anything", async () => {
    const src = source(FILES);
    const tampered: AssetSource = {
      manifest: src.manifest,
      read: async (p) => (p === "brand/opsybot-mark.svg" ? Buffer.from("<svg>evil</svg>") : src.read(p)),
    };
    const { s, puts } = store();
    await expect(copyAssets(tampered, s)).rejects.toThrow("assets/brand/opsybot-mark.svg does not match its manifest's sha256");
    expect(puts).toEqual([]);
  });

  // Review Focus 3.
  it.each([
    ["climbs out of assets/", "_next/static/../../../etc/passwd"],
    ["is absolute", "/etc/passwd"],
    ["has a dot segment", "brand/./mark.svg"],
    ["uses a backslash", "brand\\..\\x"],
  ])("refuses a manifest whose path %s, before writing anything", async (_label, bad) => {
    const { s, puts } = store();
    const src = source(FILES, (entries) => [...entries, { path: bad, sha256: "0".repeat(64), contentType: "x", cacheControl: "x" }]);
    await expect(copyAssets(src, s)).rejects.toThrow("names an unsafe path");
    expect(puts).toEqual([]);
  });

  it("refuses a served file the package does not hold, before writing anything", async () => {
    const { s, puts } = store();
    const src = source(FILES, (entries) => [...entries, { path: "brand/gone.svg", sha256: "0".repeat(64), contentType: "x", cacheControl: "x" }]);
    await expect(copyAssets(src, s)).rejects.toThrow("the package is missing assets/brand/gone.svg");
    expect(puts).toEqual([]);
  });

  it("refuses a manifest with no build output", async () => {
    const { s } = store();
    await expect(copyAssets(source({ "brand/opsybot-mark.svg": "<svg/>" }), s)).rejects.toThrow("nothing under _next/static/");
  });

  it("refuses a manifest that is not schema 1", async () => {
    const { s } = store();
    const src: AssetSource = { manifest: async () => '{"schema":2,"assets":[]}', read: async () => Buffer.alloc(0) };
    await expect(copyAssets(src, s)).rejects.toThrow("not a schema 1 asset manifest");
  });
});

describe("isSafeAssetPath", () => {
  it.each(["_next/static/a.js", "brand/x/y.svg"])("accepts %s", (p) => expect(isSafeAssetPath(p)).toBe(true));
  it.each(["", "/a", "a//b", "a/./b", "a/../b", "..", "a\\b", "a\0b"])("refuses %j", (p) => expect(isSafeAssetPath(p)).toBe(false));
});

describe("emptyAssets", () => {
  it("deletes every object, a thousand at a time", async () => {
    const keys = Array.from({ length: 2500 }, (_, i) => `_next/static/${i}.js`);
    const { s, deletes } = store(keys);
    expect(await emptyAssets(s)).toBe(2500);
    expect(deletes.map((d) => d.length)).toEqual([1000, 1000, 500]);
  });
});

describe("fsAssetSource", () => {
  it("reads the manifest at the package root and files under assets/", async () => {
    const root = mkdtempSync(join(tmpdir(), "install-assets-"));
    mkdirSync(join(root, "assets", "brand"), { recursive: true });
    writeFileSync(join(root, "opsybots-assets.json"), '{"schema":1,"assets":[]}');
    writeFileSync(join(root, "assets", "brand", "m.svg"), "<svg/>");
    const src = fsAssetSource(root);
    expect(await src.manifest()).toBe('{"schema":1,"assets":[]}');
    expect((await src.read("brand/m.svg")).toString()).toBe("<svg/>");
  });
});
