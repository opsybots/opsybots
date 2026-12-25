// SPDX-License-Identifier: Apache-2.0
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { DeleteObjectsCommand, ListObjectsV2Command, PutObjectCommand, type S3Client } from "@aws-sdk/client-s3";

/**
 * The static asset copy (customer-edition install package spec 4.7). jobs.zip carries OpenNext's
 * assets under assets/ and their manifest at its root (tools/release/build-inside.sh), and Prepare
 * copies the files the front door serves into the stack's assets bucket.
 *
 * Every served file is read and checked against the manifest's sha256 BEFORE anything is written, so
 * a package with one bad file writes nothing. Those files are exactly the bytes Lambda's code signing
 * accepted when it deployed the install function, so the bucket only ever receives signed bytes.
 *
 * The copy is additive: it never deletes, so a tab still on the previous release keeps loading its
 * chunks. A key under _next/static/ is named by its content's hash, so one already there is skipped;
 * brand/ files keep their names across releases, so they are rewritten every time.
 */
export const MANIFEST_FILE = "opsybots-assets.json";
export const ASSETS_DIR = "assets";
export const SERVED_PREFIXES = ["_next/static/", "brand/"] as const;
const IMMUTABLE_PREFIX = "_next/static/";
/** decision 21: a rebranded logo reaches every page within the hour. */
export const BRAND_CACHE_CONTROL = "public, max-age=3600";

export interface AssetEntry {
  path: string;
  sha256: string;
  contentType: string;
  cacheControl: string;
}

export interface AssetSource {
  manifest(): Promise<string>;
  read(path: string): Promise<Buffer>;
}

export interface AssetStore {
  list(prefix: string): Promise<string[]>;
  put(key: string, body: Buffer, contentType: string, cacheControl: string): Promise<void>;
  delete(keys: string[]): Promise<void>;
}

/** A relative path that stays under assets/: no empty, "." or ".." segment, no leading slash, no backslash. */
export function isSafeAssetPath(path: string): boolean {
  if (path === "" || path.startsWith("/") || path.includes("\\") || path.includes("\0")) return false;
  return path.split("/").every((seg) => seg !== "" && seg !== "." && seg !== "..");
}

function isRecord(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}

export function parseAssetManifest(text: string): AssetEntry[] {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new Error(`${MANIFEST_FILE} is not JSON`);
  }
  if (!isRecord(doc) || doc.schema !== 1 || !Array.isArray(doc.assets)) {
    throw new Error(`${MANIFEST_FILE} is not a schema 1 asset manifest`);
  }
  return doc.assets.map((a: unknown, i: number) => {
    if (
      !isRecord(a) ||
      typeof a.path !== "string" ||
      typeof a.sha256 !== "string" ||
      !/^[0-9a-f]{64}$/.test(a.sha256) ||
      typeof a.contentType !== "string" ||
      typeof a.cacheControl !== "string"
    ) {
      throw new Error(`${MANIFEST_FILE} entry ${i} is malformed`);
    }
    if (!isSafeAssetPath(a.path)) throw new Error(`${MANIFEST_FILE} names an unsafe path: ${JSON.stringify(a.path)}`);
    return { path: a.path, sha256: a.sha256, contentType: a.contentType, cacheControl: a.cacheControl };
  });
}

export async function copyAssets(source: AssetSource, store: AssetStore): Promise<{ written: number; skipped: number }> {
  const served = parseAssetManifest(await source.manifest()).filter((e) =>
    SERVED_PREFIXES.some((prefix) => e.path.startsWith(prefix)),
  );
  if (!served.some((e) => e.path.startsWith(IMMUTABLE_PREFIX))) {
    throw new Error("The asset manifest lists nothing under _next/static/, so this package cannot serve its pages.");
  }
  const checked: { entry: AssetEntry; body: Buffer }[] = [];
  for (const entry of served) {
    let body: Buffer;
    try {
      body = await source.read(entry.path);
    } catch {
      throw new Error(`the package is missing assets/${entry.path}, which its manifest lists. Nothing was copied.`);
    }
    if (createHash("sha256").update(body).digest("hex") !== entry.sha256) {
      throw new Error(`assets/${entry.path} does not match its manifest's sha256. Nothing was copied.`);
    }
    checked.push({ entry, body });
  }
  const existing = new Set(await store.list(IMMUTABLE_PREFIX));
  let written = 0;
  let skipped = 0;
  for (const { entry, body } of checked) {
    const immutable = entry.path.startsWith(IMMUTABLE_PREFIX);
    if (immutable && existing.has(entry.path)) {
      skipped++;
      continue;
    }
    await store.put(entry.path, body, entry.contentType, immutable ? entry.cacheControl : BRAND_CACHE_CONTROL);
    written++;
  }
  return { written, skipped };
}

/** Prepare's Delete: everything in the bucket, so CloudFormation can delete it. */
export async function emptyAssets(store: AssetStore): Promise<number> {
  const keys = await store.list("");
  for (let i = 0; i < keys.length; i += 1000) await store.delete(keys.slice(i, i + 1000));
  return keys.length;
}

/** The package Lambda unpacked: the manifest at its root, the files under assets/. */
export function fsAssetSource(root: string = process.env.LAMBDA_TASK_ROOT || process.cwd()): AssetSource {
  return {
    manifest: () => readFile(join(root, MANIFEST_FILE), "utf8"),
    // parseAssetManifest has already refused any path that could leave assets/.
    read: (path) => readFile(join(root, ASSETS_DIR, path)),
  };
}

/**
 * The stack's assets bucket. Listing (s3:ListBucket) decides what exists, rather than HeadObject,
 * which would need s3:GetObject the install role does not hold.
 */
export function s3AssetStore(client: S3Client, bucket: string): AssetStore {
  return {
    async list(prefix) {
      const keys: string[] = [];
      let token: string | undefined;
      do {
        const page = await client.send(
          new ListObjectsV2Command({ Bucket: bucket, Prefix: prefix || undefined, ContinuationToken: token }),
        );
        for (const o of page.Contents ?? []) if (o.Key) keys.push(o.Key);
        token = page.IsTruncated ? page.NextContinuationToken : undefined;
      } while (token);
      return keys;
    },
    async put(key, body, contentType, cacheControl) {
      await client.send(
        new PutObjectCommand({ Bucket: bucket, Key: key, Body: body, ContentType: contentType, CacheControl: cacheControl }),
      );
    },
    async delete(keys) {
      if (keys.length === 0) return;
      const res = await client.send(
        new DeleteObjectsCommand({ Bucket: bucket, Delete: { Objects: keys.map((Key) => ({ Key })), Quiet: true } }),
      );
      if (res.Errors?.length) throw new Error(`could not delete ${res.Errors.length} objects from the assets bucket`);
    },
  };
}
