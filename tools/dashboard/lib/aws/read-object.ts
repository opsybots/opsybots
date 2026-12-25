// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { GetObjectCommand } from "@aws-sdk/client-s3";
import type { AccountContext } from "./client";

/**
 * The largest object the dashboard reads from a findings bucket. A run with thousands of findings is a
 * few megabytes. Every connected account's bucket belongs to that account, and one process reads them
 * all, so without a limit one enormous file in one account runs the process out of memory and stops
 * every other account's weekly brief with it.
 */
export const MAX_OBJECT_BYTES = 10 * 1024 * 1024;

/** The object's text, refused by its size before its body is read. */
export async function readObjectText(ctx: AccountContext, key: string): Promise<string | undefined> {
  const out = await ctx.clients.s3.send(new GetObjectCommand({ Bucket: ctx.bucket, Key: key }));
  if ((out.ContentLength ?? 0) > MAX_OBJECT_BYTES) {
    // Closes the connection rather than leaving the body to arrive unread.
    (out.Body as { destroy?: () => void } | undefined)?.destroy?.();
    throw Object.assign(new Error("The file is over the 10 MB this dashboard reads."), { name: "ObjectTooLarge" });
  }
  return out.Body?.transformToString();
}

/** 200,000 files: far more than years of runs, and little enough to hold. */
export const MAX_LIST_PAGES = 200;

/** Called with each page asked for, so a bucket with endless files is given up on. */
export function refuseEndlessListing(page: number): void {
  if (page <= MAX_LIST_PAGES) return;
  throw Object.assign(new Error("There are too many files here for this dashboard to list."), { name: "TooManyFiles" });
}
