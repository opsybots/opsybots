// SPDX-License-Identifier: Apache-2.0
import { ErrorBanner } from "@/components/error-banner";
import { BestPracticesCard } from "@/components/best-practices-card";
import { buildPracticeCard } from "@/lib/practice-card";
import { loadOverviewPractices } from "./overview-practices";
import { AwsAccessError } from "@/lib/aws/s3";
import type { Stance } from "@/lib/stance";

/**
 * The Overview's one FULL-tier read, isolated behind its own Suspense boundary by the page.
 *
 * The rest of the Overview runs on the header tier and must not wait for this. Keep the load
 * INSIDE this component, through `loadOverviewPractices`, which the Executive tiles share:
 * hoisting it into OverviewBody would put every agent's finding bodies on the critical path of the
 * most-visited page, and nothing else would notice.
 * `app/(app)/page.test.ts` is the test that would, and it exists for exactly that edit.
 *
 * Why the expensive tier at all: the card's numbers must agree with /practices after a suppression
 * change, and evaluating a partial suppression needs finding_id and resource.ids. Both surfaces go
 * through the same lib/practices-load.ts for that reason. Measured cost is in spec section 9.
 *
 * Failure independence here covers AwsAccessError only, the same limit the Fleet page documents.
 * Any other throw reaches the Overview's segment boundary and takes the whole page.
 */
export async function BestPracticesSection({ stance }: { stance: Stance }) {
  let rows;
  try {
    ({ rows } = await loadOverviewPractices());
  } catch (err) {
    if (err instanceof AwsAccessError) {
      return (
        <ErrorBanner
          resource={err.resource}
          code={err.code}
          message={err.message}
          origin={err.origin}
        />
      );
    }
    throw err;
  }
  return <BestPracticesCard view={buildPracticeCard(rows)} stance={stance} />;
}
