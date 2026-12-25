// SPDX-License-Identifier: Apache-2.0
import type { ReactNode } from "react";
import type { FindingDetail } from "@/app/(app)/findings/actions";
import type { SlimFinding } from "@/lib/findings-slice";
import type { ActionType } from "@/lib/schema/findings";

const ACTION_WORDS: Record<ActionType, string> = {
  manual_review: "Needs a person",
  auto_remediable: "Can be automated",
  informational: "For information",
};

// Drawn inside the edge, so neither the row's border nor a neighbour covers it.
const FOCUS =
  "focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent-text";

function evidenceText(raw: unknown): string {
  if (raw === undefined || raw === null) return "";
  return (typeof raw === "string" ? raw : JSON.stringify(raw, null, 2)).trimEnd();
}

/** Closed until somebody opens it, whatever its length. */
function Fold({ label, children }: { label: string; children: ReactNode }) {
  return (
    // Named, because the row around it is an open `group` too.
    <details className="group/fold border-t border-line">
      <summary
        className={`flex cursor-pointer list-none items-center gap-2 px-4 py-2.5 text-xs font-medium text-fg-muted hover:text-fg md:px-5 [&::-webkit-details-marker]:hidden ${FOCUS}`}
      >
        <span
          aria-hidden="true"
          className="select-none transition-transform group-open/fold:rotate-90"
        >
          ›
        </span>
        {label}
      </summary>
      <div className="space-y-3 px-4 pb-4 md:px-5">{children}</div>
    </details>
  );
}

/** What Technical adds below an open finding: how it was found, and what it is filed under. */
export function TechnicalFolds({ f, detail }: { f: SlimFinding; detail: FindingDetail }) {
  const { query, raw, s3_ref: file } = detail.evidence;
  const evidence = evidenceText(raw);
  const lines = evidence ? evidence.split("\n").length : 0;
  const count = lines > 0 ? `, ${lines} ${lines === 1 ? "line" : "lines"} of evidence` : "";

  return (
    <div className="technical-only">
      {query || evidence || file ? (
        <Fold label={`How we checked${count}`}>
          {query ? (
            <p className="max-w-[80ch] font-mono text-xs leading-5 text-fg wrap-anywhere">{query}</p>
          ) : null}
          {evidence ? (
            // Focusable, so the keyboard can scroll it.
            <pre
              tabIndex={0}
              role="region"
              aria-label="Evidence"
              className={`max-h-96 overflow-auto rounded-md border border-line bg-surface-2 p-3 font-mono text-xs leading-5 text-fg ${FOCUS}`}
            >
              {evidence}
            </pre>
          ) : null}
          {file ? (
            <p className="text-xs leading-5 text-fg-muted">
              Full evidence file <code className="font-mono text-fg wrap-anywhere">{file}</code>
            </p>
          ) : null}
        </Fold>
      ) : null}
      <Fold label="Finding ID, type and tags">
        <dl className="grid grid-cols-[6rem_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-xs leading-5 text-fg [&>dt]:text-fg-muted">
          <dt>Finding ID</dt>
          <dd className="font-mono wrap-anywhere">{f.finding_id}</dd>
          <dt>Type</dt>
          <dd className="font-mono wrap-anywhere">{f.resource.type}</dd>
          <dt>Action</dt>
          <dd>{ACTION_WORDS[detail.recommendation.action_type]}</dd>
          {detail.confidence ? (
            <>
              <dt>Confidence</dt>
              <dd className="capitalize">{detail.confidence}</dd>
            </>
          ) : null}
          {detail.tags.length > 0 ? (
            <>
              <dt>Tags</dt>
              <dd className="font-mono wrap-anywhere">{detail.tags.join(", ")}</dd>
            </>
          ) : null}
        </dl>
      </Fold>
    </div>
  );
}
