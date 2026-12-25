// SPDX-License-Identifier: Apache-2.0
import { ExecutiveOverview, type ExecutiveOverviewProps } from "@/components/executive-overview";
import { buildPracticeCard } from "@/lib/practice-card";
import { AwsAccessError } from "@/lib/aws/s3";
import { loadOverviewPractices } from "./overview-practices";

/**
 * The Executive Overview once the practice rows have streamed in.
 *
 * The page renders this inside a Suspense boundary whose fallback is the same ExecutiveOverview
 * with `practices="loading"`, so the verdict, the totals and every pillar tile paint from the
 * header tier at once and only the practice lines wait. The read is the one the Technical Best
 * Practices card makes (`loadOverviewPractices`, request-cached), never a second one.
 *
 * An AwsAccessError leaves the practice lines out rather than bannering here: the Technical card
 * carries the banner, and a reader who wants posture loses only the coverage figures. Any other
 * throw reaches the Overview's segment boundary, the same as BestPracticesSection.
 */
export async function ExecutiveSection(props: Omit<ExecutiveOverviewProps, "practices">) {
  let practices: ExecutiveOverviewProps["practices"] = null;
  try {
    const { rows } = await loadOverviewPractices();
    practices = buildPracticeCard(rows);
  } catch (err) {
    if (!(err instanceof AwsAccessError)) throw err;
  }
  return <ExecutiveOverview {...props} practices={practices} />;
}
