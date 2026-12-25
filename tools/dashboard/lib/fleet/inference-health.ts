// SPDX-License-Identifier: Apache-2.0
import { geoForRegion } from "@/lib/brief-narrative";
import type { BedrockAccessCause } from "@/lib/aws/bedrock-access";

/**
 * Has this account's inference been quietly degrading?
 *
 * Read ENTIRELY from provenance that is already stored: `metrics.llm_status` on every run, and
 * the `modelId` the weekly report archives. It makes NO AWS call, which is the whole point. The
 * active probe (lib/onboarding/verify.ts) can only answer for the moment a human is looking; the
 * problem this exists for is the six weeks afterwards, and an account that was fine at connect
 * time and broke later is invisible to onboarding-time detection.
 *
 * Pure, so both halves are optional at the call site: a caller that has runs but no report in
 * hand passes `briefModelId: null` rather than fetching one, because fetching one would be the
 * AWS call this module refuses to make.
 */
export type InferenceFindingKind = "runs_unreviewed" | "brief_left_geography";

export interface InferenceFinding {
  kind: InferenceFindingKind;
  /** The account's own Region: where its agents call Bedrock from, and where the console link opens. */
  region: string;
  /** One sentence on what was observed. The FIX is remediationFor(cause, region). */
  detail: string;
  /**
   * Always "unknown_denial". Passive detection sees a CONSEQUENCE, never the error that caused
   * it, so it cannot tell an account Claude was never set up for from a missing IAM permission
   * or an SCP. That cause names all of them, which is the honest answer rather than a guess that
   * sends people to fix the wrong thing.
   */
  cause: BedrockAccessCause;
}

/** Mirrors `RunMetrics.llm_status` in lib/schema/findings.ts, widened with the null that an
 *  absent field reads as. Written out rather than derived: that schema exports a Zod VALUE, not
 *  a type, so there is nothing to index into. */
export type LlmStatus = "reviewed" | "fallback" | "disabled" | null;

export interface InferenceHealthInput {
  /** The Region the account's agents are deployed in, and therefore infer in. */
  accountRegion: string;
  /** `metrics.llm_status` from each agent's most recent run. `null` = a pre-provenance run. */
  runStatuses: LlmStatus[];
  /** The model id the latest weekly report recorded, or null when none is in hand. */
  briefModelId: string | null;
}

export function inferenceFindingFor(input: InferenceHealthInput): InferenceFinding | null {
  const { accountRegion, runStatuses, briefModelId } = input;
  const region = accountRegion;

  // "disabled" is drift-watcher and any --no-llm run: the LLM was never asked, so nothing was
  // denied. null is a run written before provenance existed, and absent means unknown, which is
  // the convention the schema states. Neither is evidence of anything.
  const judged = runStatuses.filter((s) => s === "reviewed" || s === "fallback");

  // A single "reviewed" run proves Bedrock accepts these credentials, so a fallback beside it is
  // a throttle or one agent's bad day, not an access problem. Only an account where NOTHING got
  // reviewed is being degraded in the way this finding claims.
  if (judged.length > 0 && !judged.includes("reviewed")) {
    return {
      kind: "runs_unreviewed",
      region,
      detail:
        "Findings are being written without model review: every recent run fell back to raw " +
        "scanner output.",
      cause: "unknown_denial",
    };
  }

  // A brief composed outside the account's own geography means it was composed on the
  // dashboard's own credentials in the default US Bedrock region, which is the transfer the geo
  // profiles exist to prevent. `us.` for a US account IS in geography; flagging it would cry wolf
  // at most of the fleet.
  const geo = geoForRegion(region);
  if (geo && briefModelId) {
    const briefGeo = briefModelId.split(".")[0];
    if (briefGeo && briefGeo !== geo) {
      return {
        kind: "brief_left_geography",
        region,
        detail:
          `The latest weekly brief was composed on a ${briefGeo}. inference profile rather than ` +
          `${geo}., which means it ran on the dashboard's own credentials, outside this account's geography.`,
        cause: "unknown_denial",
      };
    }
  }

  return null;
}
