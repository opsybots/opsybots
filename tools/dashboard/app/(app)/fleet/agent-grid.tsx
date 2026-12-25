// SPDX-License-Identifier: Apache-2.0
import { Card, CardBody } from "@/components/ui/card";
import { ErrorBanner } from "@/components/error-banner";
import { AgentsExplorer } from "@/components/agents-explorer";
import { AgentsHeading } from "@/components/agents-heading";
import { rollupPillars, pillarChips } from "@/lib/pillars";
import { loadTenantViews } from "@/lib/load-views";
import { AwsAccessError } from "@/lib/aws/errors";
import { currentTenantAccount, getAccountHealth } from "@/lib/fleet/account-health";
import { cadenceByAgent } from "@/lib/fleet-page";

/**
 * How long the grid will wait for cadence before rendering without it.
 *
 * A bound is needed because failure here is not always a throw: `getAccountHealth` catches its own
 * discovery failure and returns `disconnectedHealth()`, so on an account that is slow and then
 * unreachable the read does not reject, it just takes the SDK's full request timeout
 * (`AWS_REQUEST_TIMEOUT_MS`, 8s) plus its retries and then yields no rows. Unbounded, the grid sat
 * behind all of that to render decoration that was never going to arrive.
 *
 * Three seconds is `AWS_CONNECTION_TIMEOUT_MS`, the SDK's own line between "slow" and "this socket
 * is not coming up". A reachable control plane answers this in tens of milliseconds, so nothing
 * healthy loses the race; past that point the read is in retry territory, where an answer arrives
 * too late to decorate anything. It is also a twentieth of the 60s the web function and the API
 * Gateway integration allow a request, so losing the race costs the rest of the request almost
 * nothing. Deliberately NOT imported from `lib/aws/client.ts`:
 * that constant bounds one SDK call and this one bounds a whole page section, so a future change to
 * either should not silently move the other.
 */
export const CADENCE_BUDGET_MS = 3_000;

/** Cadence is decoration on this page, so ANY failure yields no cadence rather than an error.
 *  A bare catch is right here precisely because there is no failure worth reporting: the schedule
 *  section below reports the same outage properly, and reporting it twice on one page is noise.
 *  `currentTenantAccount`/`getAccountHealth` are both `cache()`-memoized per request, so when the
 *  schedule roll-up below needs the same tenant's account health on the same render, the two share
 *  one control-plane read + AWS discovery fan-out instead of paying for it twice. */
async function cadences(): Promise<Record<string, string>> {
  try {
    const account = await currentTenantAccount();
    if (!account) return {};
    return cadenceByAgent((await getAccountHealth(account)).rows);
  } catch {
    return {};
  }
}

/**
 * `cadences()` with a deadline: no cadence rather than an unbounded wait.
 *
 * `cadences()` never rejects, so this race cannot either and abandoning it orphans no rejection.
 * Losing the race does not cancel the underlying read either: it keeps running under
 * `getAccountHealth`'s `cache()` memo, so the schedule roll-up below still gets its answer when it
 * arrives, and still pays for only one discovery fan-out between the two sections.
 *
 * `budgetMs` is a parameter so a test can drive the deadline directly instead of waiting one out.
 */
export async function cadencesWithinBudget(
  budgetMs: number = CADENCE_BUDGET_MS,
): Promise<Record<string, string>> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const lapsed = new Promise<Record<string, string>>((resolve) => {
    timer = setTimeout(() => resolve({}), budgetMs);
  });
  try {
    return await Promise.race([cadences(), lapsed]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * The agent grid. Loads agent views from the findings bucket, a read that does not depend on the
 * control plane, so a tenant whose control-plane read fails still gets every card, which is what
 * keeps Fleet no worse than /agents was.
 *
 * Cadence is layered on afterward as a best-effort control-plane decoration (see
 * `cadencesWithinBudget` above): it can never blank or fail this section, and it is awaited only
 * up to `CADENCE_BUDGET_MS`, after which the section paints with no cadence line. The two sections
 * sit in separate Suspense boundaries so that each paints when ITS OWN data is ready, and this is
 * what keeps that true of the grid: the fact that the roll-up below awaits the same memoized read
 * anyway is not a reason for the grid to wait it out, because the roll-up is the section that
 * cannot render without it.
 */
export async function FleetAgentGrid() {
  let views;
  let now;
  try {
    ({ views, now } = await loadTenantViews());
  } catch (err) {
    if (err instanceof AwsAccessError) {
      // The SAME heading component AgentsExplorer renders on success, so the section keeps its
      // identity when it fails instead of leaving an unlabelled banner that reads as the whole
      // page having failed, and so the two spellings of it cannot drift apart.
      return (
        <div className="space-y-3">
          <AgentsHeading />
          <ErrorBanner resource={err.resource} code={err.code} message={err.message} origin={err.origin} />
        </div>
      );
    }
    throw err;
  }

  if (views.length === 0) {
    return (
      <Card>
        <CardBody>
          <p className="text-sm text-fg-muted">
            No agents yet. Once an agent completes its first scan, it shows up here.
          </p>
        </CardBody>
      </Card>
    );
  }

  const cadenceMap = await cadencesWithinBudget();

  return (
    <AgentsExplorer
      views={views}
      chips={pillarChips(rollupPillars(views))}
      nowMs={now.getTime()}
      cadences={cadenceMap}
    />
  );
}
