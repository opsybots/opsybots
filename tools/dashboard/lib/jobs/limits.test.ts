// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  JOBS_PASS_DEADLINE_MS,
  JOBS_WATCHDOG_MS,
  JOBS_LAMBDA_TIMEOUT_MS,
  LAMBDA_MAX_TIMEOUT_MS,
  PREWARM_STOP_MS,
  REPORT_DELIVERY_RESERVE_MS,
  SLACK_POST_TIMEOUT_MS,
  SLACK_POST_SPACING_MS,
  SLACK_DELIVERY_BUDGET_MS,
  SLACK_CHANNEL_RETRY_MS,
} from "./limits";
import { BEDROCK_REQUEST_TIMEOUT_MS } from "@/lib/aws/client";

describe("jobs time limits", () => {
  it("keeps the in-pass deadline at 8 minutes, inside the 10-minute cadence", () => {
    expect(JOBS_PASS_DEADLINE_MS).toBe(8 * 60_000);
  });

  it("puts the watchdog at 13 minutes, under Lambda's 15-minute ceiling", () => {
    expect(JOBS_WATCHDOG_MS).toBe(13 * 60_000);
  });

  it("orders the four bounds so each one can actually fire before the next", () => {
    // This is the invariant, and it is the reason these constants live together. Break the
    // order and the failure is SILENT: Lambda kills the pass before our watchdog fires, and
    // Lambda's own timeout line is plain text that matches no JSON metric filter, so a filter on
    // jobs_pass_failure goes quiet on exactly the wedge case it exists for.
    expect(JOBS_PASS_DEADLINE_MS).toBeLessThan(JOBS_WATCHDOG_MS);
    expect(JOBS_WATCHDOG_MS).toBeLessThan(JOBS_LAMBDA_TIMEOUT_MS);
    expect(JOBS_LAMBDA_TIMEOUT_MS).toBeLessThanOrEqual(LAMBDA_MAX_TIMEOUT_MS);
  });

  it("keeps the watchdog well clear of the deadline so it only catches a genuine hang", () => {
    expect(JOBS_WATCHDOG_MS - JOBS_PASS_DEADLINE_MS).toBeGreaterThanOrEqual(4 * 60_000);
  });

  it("stops the report prewarm 6 minutes into the pass, before the in-pass deadline", () => {
    expect(PREWARM_STOP_MS).toBe(6 * 60_000);
    expect(PREWARM_STOP_MS).toBeLessThan(JOBS_PASS_DEADLINE_MS);
  });

  it("leaves one brief's Bedrock timeout and the delivery reserve before the watchdog", () => {
    // The prewarm checks its stop BEFORE each account, so a pass can run past it by one brief.
    // One Bedrock attempt is bounded by BEDROCK_REQUEST_TIMEOUT_MS; delivery runs after the
    // prewarm in the same job. If this fails, the watchdog kills a pass that did nothing wrong,
    // and the delivery that should have followed the prewarm never runs. A brief that retries
    // past one attempt is not covered: the watchdog is still the bound for a wedged call.
    expect(PREWARM_STOP_MS + BEDROCK_REQUEST_TIMEOUT_MS + REPORT_DELIVERY_RESERVE_MS).toBeLessThan(
      JOBS_WATCHDOG_MS,
    );
  });

  it("fits Slack delivery, and the last post it starts, inside the delivery reserve", () => {
    // The budget stops posts from STARTING, so one may still be waiting on Slack when it ends.
    expect(SLACK_DELIVERY_BUDGET_MS + SLACK_POST_TIMEOUT_MS).toBeLessThan(REPORT_DELIVERY_RESERVE_MS);
  });

  it("times one Slack post out at 10 seconds, spaces posts and retries a channel hourly", () => {
    expect(SLACK_POST_TIMEOUT_MS).toBe(10_000);
    expect(SLACK_POST_SPACING_MS).toBe(1_100);
    expect(SLACK_DELIVERY_BUDGET_MS).toBe(150_000);
    expect(SLACK_CHANNEL_RETRY_MS).toBe(60 * 60_000);
  });
});
