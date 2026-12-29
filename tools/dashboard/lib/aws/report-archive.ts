// SPDX-License-Identifier: Apache-2.0
import "server-only";
import {
  ListObjectsV2Command,
  PutObjectCommand,
} from "@aws-sdk/client-s3";
import { AwsAccessError, asAwsError } from "./s3";
import type { AccountContext } from "./client";
import { readObjectText, refuseEndlessListing } from "./read-object";
import type { ReportModel } from "@/lib/brief-compose";
import { parseStoredReport } from "@/lib/reports/stored-report";
import { isWeekStart } from "@/lib/week";

const REPORTS_PREFIX = "_reports";
const WEEK_KEY_RE = /_reports\/account_id=[^/]+\/(\d{4}-\d{2}-\d{2})\.json$/;

export interface ArchivedReport {
  weekStart: string;
  report: ReportModel;
}

export interface ReportArchive {
  getReport(weekMonday: string, ctx: AccountContext): Promise<ReportModel | null>;
  putReport(weekMonday: string, report: ReportModel, ctx: AccountContext): Promise<void>;
  listReports(
    ctx: AccountContext,
    opts: { limit: number; before?: string },
  ): Promise<{ items: ArchivedReport[]; nextBefore: string | null }>;
}

export function reportKey(accountId: string, weekMonday: string): string {
  return `${REPORTS_PREFIX}/account_id=${accountId}/${weekMonday}.json`;
}

/** The parsed JSON, or undefined when the text is not JSON. */
function jsonOf(body: string): unknown {
  try {
    return JSON.parse(body);
  } catch {
    return undefined;
  }
}

/** Null when there is no report for the week, or when what is stored there is not one (stored-report.ts). */
async function getReport(weekMonday: string, ctx: AccountContext): Promise<ReportModel | null> {
  const key = reportKey(ctx.accountId!, weekMonday);
  try {
    const body = await readObjectText(ctx, key);
    if (!body) return null;
    const report = parseStoredReport(jsonOf(body));
    if (!report) console.error(`[report-archive] not a report, ignored (account=${ctx.accountId} week=${weekMonday})`);
    return report;
  } catch (err) {
    const { code, message } = asAwsError(err);
    if (code === "NoSuchKey" || code === "NotFound" || code === "404") return null;
    throw new AwsAccessError(`s3://${ctx.bucket}/${key}`, code, message);
  }
}

async function putReport(weekMonday: string, report: ReportModel, ctx: AccountContext): Promise<void> {
  const key = reportKey(ctx.accountId!, weekMonday);
  try {
    await ctx.clients.s3.send(
      new PutObjectCommand({
        Bucket: ctx.bucket,
        Key: key,
        Body: JSON.stringify(report),
        ContentType: "application/json",
      }),
    );
  } catch (err) {
    const { code, message } = asAwsError(err);
    throw new AwsAccessError(`s3://${ctx.bucket}/${key}`, code, message);
  }
}

async function listReports(
  ctx: AccountContext,
  opts: { limit: number; before?: string },
): Promise<{ items: ArchivedReport[]; nextBefore: string | null }> {
  const prefix = `${REPORTS_PREFIX}/account_id=${ctx.accountId!}/`;
  const weeks: string[] = [];
  let token: string | undefined;
  try {
    let page = 0;
    do {
      refuseEndlessListing(++page);
      const out = await ctx.clients.s3.send(
        new ListObjectsV2Command({ Bucket: ctx.bucket, Prefix: prefix, ContinuationToken: token }),
      );
      for (const obj of out.Contents ?? []) {
        const m = obj.Key?.match(WEEK_KEY_RE);
        // The name is no more to be trusted than the body: a day that is not a week's Monday is not
        // a report of ours, and an impossible one would break every date sum on the page.
        if (m && m[1] && isWeekStart(m[1])) weeks.push(m[1]);
      }
      token = out.IsTruncated ? out.NextContinuationToken : undefined;
    } while (token);
  } catch (err) {
    const { code, message } = asAwsError(err);
    throw new AwsAccessError(`s3://${ctx.bucket}/${prefix}`, code, message);
  }

  const sorted = weeks
    .sort((a, b) => (a < b ? 1 : a > b ? -1 : 0)) // most-recent-first
    .filter((w) => (opts.before ? w < opts.before : true));
  const pageKeys = sorted.slice(0, opts.limit);
  // Derive the cursor from the KEY list, not the fetched bodies: a transient per-object read
  // failure must never hide the "Load older" control. nextBefore is the oldest key on this page
  // when older keys remain, so paging is robust even if a body below fails to load.
  const nextBefore = sorted.length > opts.limit ? pageKeys[pageKeys.length - 1]! : null;

  // Fetch bodies in parallel with a soft cap; skip any object that fails to read.
  const concurrency = 8;
  const items: ArchivedReport[] = [];
  let i = 0;
  async function worker() {
    while (i < pageKeys.length) {
      const idx = i++;
      const w = pageKeys[idx]!;
      try {
        const report = await getReport(w, ctx);
        if (report) items.push({ weekStart: w, report });
      } catch (e) {
        console.error(`[report-archive] list body read failed (week=${w})`, e);
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, pageKeys.length) }, worker));
  items.sort((a, b) => (a.weekStart < b.weekStart ? 1 : a.weekStart > b.weekStart ? -1 : 0));
  return { items, nextBefore };
}

export const liveReportArchive: ReportArchive = { getReport, putReport, listReports };
