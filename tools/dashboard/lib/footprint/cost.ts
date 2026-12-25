// SPDX-License-Identifier: Apache-2.0
/**
 * What running OpsyBots costs inside the customer's own account.
 *
 * Every component carries its BASIS in the model, not only in the copy, so a later edit cannot
 * render a derived number as a billed one. Bedrock is metered because we record it per run;
 * Lambda and S3 are derived; everything else is omitted by name rather than estimated.
 */
import type { Prices } from "./prices";

export const COST_WINDOW_DAYS = 30;
const BYTES_PER_GIB = 1024 ** 3;
const DAYS_PER_MONTH = 30;

export type CostBasis = "metered" | "derived";

export interface CostRun {
  agentId: string;
  modelCostUsd: number;
  durationSeconds: number;
}

export interface CostInputs {
  /** Every run in the window, across every region. Not the representative run per region. */
  runs: CostRun[];
  /** Configured memory per agent, from the GetFunction the health path already makes. */
  memoryMbByAgent: Record<string, number>;
  storageBytes: number;
  windowDays: number;
  /** True when a per-agent run-key listing came back at its cap, so `storageBytes` may be
   *  missing objects the listing never reached. Storage is billed on everything stored, so a
   *  capped listing understates the bill rather than merely undersampling it; the storage
   *  component must say so rather than render a floor as if it were the full total. Defaults to
   *  false so an existing caller that has not thought about this reads as complete, matching its
   *  prior behavior. */
  storageIncomplete?: boolean;
  /** True when the cost window held more runs than the header fetch's cap, so `runs` covers only
   *  the most recent ones rather than every run actually in the window. Distinct from
   *  `runsUnreadable`: this is "the window held more than we read," not "we tried to read a run
   *  and could not." The Bedrock and Lambda components must say so rather than render a partial
   *  total as if it were complete. Defaults to false. */
  runsCapped?: boolean;
  /** Count of runs inside the window (and inside the cap) whose header fetch failed outright, so
   *  they are simply missing from `runs` rather than merely excluded for an unpriced field.
   *  Distinct from `runsCapped`: this is "we tried to read N runs and could not," not "the window
   *  held more than we read." Defaults to 0. */
  runsUnreadable?: number;
}

export interface CostComponent {
  id: "bedrock" | "lambda" | "s3-storage";
  label: string;
  usd: number;
  basis: CostBasis;
  detail: string;
}

export interface CostModel {
  windowDays: number;
  components: CostComponent[];
  totalUsd: number;
  omitted: string[];
  priceBasisRegion: string;
  pricesAsOf: string;
}

function plural(count: number, word: string): string {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

export function buildCostModel(inputs: CostInputs, prices: Prices): CostModel {
  // run.modelCostUsd comes out of a run document in the customer's S3 bucket, exactly like
  // run.agentId and run.durationSeconds below, so nothing about it is trusted to be a
  // well-formed finite number just because the type declares it one. A NaN or Infinity value
  // would otherwise propagate straight through the sum into totalUsd and put "$NaN" (or an
  // infinite total) on a page making a financial claim to a customer. A run this cannot price is
  // excluded and counted, the same treatment as an unpriced Lambda run below, never silently
  // dropped without saying so.
  let bedrockUsd = 0;
  let bedrockCounted = 0;
  let bedrockSkipped = 0;
  for (const run of inputs.runs) {
    if (typeof run.modelCostUsd === "number" && Number.isFinite(run.modelCostUsd)) {
      bedrockUsd += run.modelCostUsd;
      bedrockCounted += 1;
    } else {
      bedrockSkipped += 1;
    }
  }

  let gbSeconds = 0;
  let priced = 0;
  let unpriced = 0;
  for (const run of inputs.runs) {
    // Object.hasOwn, not a bare lookup: run.agentId comes out of a run document in the
    // customer's S3 bucket, so an agent id of "constructor" or "toString" would otherwise read a
    // function off Object.prototype, pass the truthiness check below, and poison the total with
    // NaN. Same class of bug as the one caught in resolve.ts.
    const memoryMb = Object.hasOwn(inputs.memoryMbByAgent, run.agentId)
      ? inputs.memoryMbByAgent[run.agentId]
      : undefined;
    // An agent whose function we could not describe is counted as unpriced rather than assigned
    // a default memory. A guessed memory is a guessed bill.
    if (typeof memoryMb !== "number" || !Number.isFinite(memoryMb) || memoryMb <= 0) {
      unpriced += 1;
      continue;
    }
    // Same skepticism applies to duration: it is nonsensical for a run to take negative time, and
    // a negative or non-finite value would otherwise produce a negative or non-finite dollar
    // figure, exactly as false a claim as a NaN one.
    if (
      typeof run.durationSeconds !== "number" ||
      !Number.isFinite(run.durationSeconds) ||
      run.durationSeconds < 0
    ) {
      unpriced += 1;
      continue;
    }
    gbSeconds += run.durationSeconds * (memoryMb / 1024);
    priced += 1;
  }
  const lambdaUsd = gbSeconds * prices.lambdaGbSecondUsd + priced * prices.lambdaRequestUsd;

  const storageUsd =
    (inputs.storageBytes / BYTES_PER_GIB) *
    prices.s3StandardGbMonthUsd *
    (inputs.windowDays / DAYS_PER_MONTH);

  // Appended verbatim to a component's detail, never folded into the run/skip counts above: those
  // counts describe runs we READ, this describes runs or objects we never got to. Conflating the
  // two would let a capped total read as if every excluded run had merely failed to price, which
  // is a materially different, and materially rosier, claim than "we did not look at everything."
  //
  // The two notes stay separate sentences on purpose: "the window held more runs than we read" and
  // "we could not read N runs" are different facts about different failures (a cap vs. a fetch
  // that threw), and a customer who can only see one sentence should not have to guess which one
  // they are missing.
  const runsCappedNote = inputs.runsCapped
    ? " The window held more runs than were read, so this covers only the most recent ones."
    : "";
  const runsUnreadableNote = inputs.runsUnreadable
    ? ` ${plural(inputs.runsUnreadable, "run")} could not be read and ${
        inputs.runsUnreadable === 1 ? "is" : "are"
      } excluded from this total.`
    : "";
  const runsPartialNote = runsCappedNote + runsUnreadableNote;

  const components: CostComponent[] = [
    {
      id: "bedrock",
      label: "Bedrock model calls",
      usd: bedrockUsd,
      basis: "metered",
      detail:
        (bedrockSkipped === 0
          ? `Recorded by the agents themselves across ${plural(bedrockCounted, "run")}.`
          : `Recorded by the agents themselves across ${plural(bedrockCounted, "run")}. ${plural(
              bedrockSkipped,
              "run",
            )} excluded: recorded cost was not a finite number.`) + runsPartialNote,
    },
    {
      id: "lambda",
      label: "Lambda compute",
      usd: lambdaUsd,
      basis: "derived",
      detail:
        (unpriced === 0
          ? `Run duration times configured memory, over ${plural(priced, "run")}.`
          : `Run duration times configured memory, over ${plural(priced, "run")}. ${plural(
              unpriced,
              "run",
            )} excluded: memory or duration could not be read.`) + runsPartialNote,
    },
    {
      id: "s3-storage",
      label: "Findings storage",
      usd: storageUsd,
      basis: "derived",
      detail:
        "Stored run objects at Standard storage rates, prorated to the window. Only run objects are counted, so reports, suppressions and drift snapshots in the same bucket are not." +
        (inputs.storageIncomplete
          ? " The object listing hit its cap, so this is a floor, not the full total."
          : ""),
    },
  ];

  return {
    windowDays: inputs.windowDays,
    components,
    totalUsd: components.reduce((s, c) => s + c.usd, 0),
    omitted: [
      "KMS request charges",
      "CloudWatch Logs ingestion and storage",
      "Data transfer",
    ],
    // Derived from the price table actually used, never from anything the caller supplies:
    // pricesFor() always returns US_EAST_1_PRICES today, so a caller-supplied region string would
    // let the model claim a customer's real region priced numbers that are actually us-east-1's,
    // exactly the false-authority failure this module exists to avoid.
    priceBasisRegion: prices.region,
    pricesAsOf: prices.asOf,
  };
}
