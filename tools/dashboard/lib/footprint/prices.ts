// SPDX-License-Identifier: Apache-2.0
/**
 * AWS unit prices used to derive the in-account run cost.
 *
 * One table, one `asOf`, so a stale price is visible rather than scattered through the cost
 * math. The page states both the date and the region basis: we would rather show a customer a
 * number we can source than one that looks authoritative and is not.
 *
 * VERIFY these against the AWS pricing pages when you touch this file, and move `asOf`.
 */
export interface Prices {
  lambdaGbSecondUsd: number;
  lambdaRequestUsd: number;
  s3StandardGbMonthUsd: number;
  asOf: string;
  region: string;
}

export const US_EAST_1_PRICES: Prices = {
  lambdaGbSecondUsd: 0.0000166667,
  lambdaRequestUsd: 0.0000002,
  s3StandardGbMonthUsd: 0.023,
  asOf: "2026-09-01",
  region: "us-east-1",
};

/** Prices vary by region. We publish one basis and name it rather than pretending to per-region
 *  accuracy we have not sourced. */
export function pricesFor(_region: string): Prices {
  return US_EAST_1_PRICES;
}
