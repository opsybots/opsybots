// SPDX-License-Identifier: Apache-2.0
import type { ReactNode } from "react";
import { CopyForAgent } from "@/components/findings/copy-for-agent";
import { TechnicalFolds } from "@/components/findings/finding-folds";
import { FindingResources } from "@/components/findings/finding-resources";
import { SuppressionStrip } from "@/components/findings/suppression-strip";
import { SuppressAction } from "@/components/suppressions/suppress-action";
import { affectedTotal, openResources } from "@/lib/findings";
import { impactWording } from "@/lib/format";
import { splitNames } from "@/lib/name-segments";
import type { SlimFinding } from "@/lib/findings-slice";
import type { FindingDetail } from "@/app/(app)/findings/actions";
import type { Finding } from "@/lib/schema/findings";
import { practiceForCheck } from "@/lib/practices";
import { appPath } from "@/lib/front-door";

function Heading({ children }: { children: ReactNode }) {
  return <h3 className="text-sm font-semibold text-fg">{children}</h3>;
}

/** What the scan wrote, with its line breaks, and with the resources it names in the code font. */
function Prose({ text, names }: { text: string; names: string[] }) {
  return (
    <p className="mt-1 max-w-[32rem] whitespace-pre-line text-pretty text-sm leading-6 text-fg wrap-anywhere">
      {splitNames(text.trim(), names).map((part, i) =>
        part.isName ? (
          <code key={i} className="font-mono">
            {part.text}
          </code>
        ) : (
          part.text
        ),
      )}
    </p>
  );
}

/**
 * Rebuild a whole Finding from the slim row plus its fetched detail, for the suppress drawer.
 *
 * resource.ids MUST be detail.resourceIds (the complete list), never f.resource.ids (three).
 * The drawer prefills its partial-suppression resource ids from this object, so a truncated
 * list would silently offer 3 of N resources with no visible sign anything was missing. `total`
 * goes with them, because a run from before v0.15.0 left the row fewer than the names it held.
 */
function rehydrate(f: SlimFinding, detail: FindingDetail, total: number): Finding {
  return {
    finding_id: f.finding_id,
    severity: f.severity,
    title: f.title,
    description: detail.description,
    resource: {
      type: f.resource.type,
      ids: detail.resourceIds,
      region: f.region,
      total_count: total,
    },
    evidence: detail.evidence,
    recommendation: detail.recommendation,
    tags: detail.tags,
    metadata: f.metadata,
  };
}

/**
 * An open finding: what is wrong and what to do beside the resources it is about, with
 * Technical's detail folded below. The page's own order is the reading order on a phone, and it
 * puts the buttons before the resources, so the keyboard reaches them first.
 */
export function FindingDetailBody({
  f,
  detail,
  agentId,
  singleRun = false,
}: {
  f: SlimFinding;
  detail: FindingDetail;
  agentId: string;
  /** The page of one past run, which says nothing about a next run. */
  singleRun?: boolean;
}) {
  const { acceptance, recommendation, resourceIds } = detail;
  const open = openResources(resourceIds, acceptance?.names ?? [], recommendation.summary);
  const total = Math.max(affectedTotal(f.resource), resourceIds.length);
  // The strip and the resources both show this one. It counts what the scan listed, not the names,
  // because a finding can list one resource twice and its total then counts it twice.
  const suppressed = resourceIds.length - open.length;
  const impact = impactWording(recommendation);
  // Resolved from detail.tags, which getFindingDetail already fetches, so the reverse link costs
  // nothing on the wire. Putting a practice name on the collapsed ROW would mean a new
  // SlimFinding field across up to 2000 rows and a deliberate change to the payload gate's exact
  // field allowlist, to add a second navigation affordance beside a row that already expands.
  //
  // This closes the spine's one-way-ness: /practices already links down to its findings, and
  // nothing linked back up.
  const practice = practiceForCheck(f.agentId, detail.tags);
  // While a suppression is in force, the strip offers Change instead.
  const suppress =
    acceptance === null || acceptance.state === "removed" ? (
      <SuppressAction f={rehydrate(f, detail, total)} agentId={agentId} />
    ) : null;

  return (
    <div className="border-t border-line text-sm">
      {acceptance ? (
        <SuppressionStrip
          acceptance={acceptance}
          type={f.resource.type}
          total={total}
          suppressed={suppressed}
          agentName={f.agentName}
          agentId={agentId}
          singleRun={singleRun}
        />
      ) : null}
      <div className="grid gap-x-8 gap-y-6 p-4 md:p-5 lg:grid-cols-[minmax(0,32rem)_minmax(16rem,1fr)]">
        <div className="min-w-0 space-y-5">
          <div>
            <Heading>What we found</Heading>
            <Prose text={detail.description} names={resourceIds} />
          </div>
          <div>
            <Heading>What to do</Heading>
            <Prose text={recommendation.summary} names={resourceIds} />
            {impact ? (
              <p className={impact.saves ? "mt-2 font-semibold text-fg" : "mt-2 text-fg"}>
                {impact.open}
              </p>
            ) : null}
            {/* Never recommendation.confidence: a scan writes "low" there on a partly suppressed
                finding, whatever it was. */}
            {detail.confidence === "low" ? (
              <p className="mt-2 text-fg">Low confidence. Check it before you act.</p>
            ) : null}
          </div>
          {detail.agentText ? (
            <CopyForAgent
              text={detail.agentText}
              clearsAfter={acceptance?.state === "all" || singleRun ? null : f.agentName}
            >
              {suppress}
            </CopyForAgent>
          ) : (
            // With no box around it: for a viewer it renders nothing, and must leave no gap.
            suppress
          )}
        </div>
        <div className="min-w-0 space-y-5 lg:border-l lg:border-line lg:pl-8">
          <FindingResources
            type={f.resource.type}
            region={f.region}
            headingRegion={detail.region}
            open={open}
            listed={resourceIds.length}
            total={total}
            suppressed={suppressed}
          />
          {practice ? (
            <div>
              <Heading>Best practice</Heading>
              <a
                className="mt-1 inline-flex min-h-6 max-w-[32rem] items-center text-accent-text hover:underline"
                href={appPath("/practices")}
              >
                {practice.label}
              </a>
            </div>
          ) : null}
        </div>
      </div>
      <TechnicalFolds f={f} detail={detail} />
    </div>
  );
}
