// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PracticeRowItem, STATUS_LABEL } from "./practice-row";
import { findingsForPractice } from "@/lib/practices";
import type { PracticeRow } from "@/lib/practices";

const BASE: PracticeRow = {
  id: "cloudtrail-all-regions",
  label: "CloudTrail is recording in every region",
  why: "No record of who changed what.",
  pillarId: "security",
  references: [{ framework: "cis-aws-3.0", id: "3.1" }],
  status: "in_place",
  states: [
    {
      agentId: "security-scanner",
      agentLabel: "Guardrail Auditor",
      check: "cloudtrail_posture",
      region: "us-east-1",
      status: "pass",
      findingsCount: 0,
      worstSeverity: null,
    },
  ],
  agentsWithoutData: [],
  checksNotRun: [],
};

function render(row: PracticeRow) {
  return renderToStaticMarkup(createElement(PracticeRowItem, { row }));
}

describe("PracticeRowItem", () => {
  it("shows the practice label, the why, and the status", () => {
    const html = render(BASE);
    expect(html).toContain("CloudTrail is recording in every region");
    expect(html).toContain("No record of who changed what.");
    expect(html).toContain(STATUS_LABEL.in_place);
  });

  it("shows the reference without claiming conformance", () => {
    const html = render(BASE);
    expect(html).toContain("cis-aws-3.0 3.1");
    expect(html).not.toMatch(/complian|conformant|certified/i);
  });

  it("names the region for each backing check", () => {
    expect(render(BASE)).toContain("us-east-1");
  });

  it("names the agent that needs upgrading when there is no data", () => {
    const html = render({
      ...BASE,
      status: "not_checked",
      states: [],
      agentsWithoutData: ["security-scanner"],
      checksNotRun: [],
    });
    expect(html).toContain(STATUS_LABEL.not_checked);
    expect(html).toContain("security-scanner");
  });

  // list-none alone hides the marker in most browsers but not
  // reliably in WebKit/Safari, and with no replacement a sighted user has no cue this row
  // expands. Matches the established convention (components/manage/disclosure-row.tsx,
  // components/findings/slim-finding-row.tsx): the webkit-marker rule plus a custom chevron that
  // rotates on group-open.
  it("suppresses the native WebKit marker and renders a rotating chevron in its place", () => {
    const html = render(BASE);
    expect(html).toContain("[&amp;::-webkit-details-marker]:hidden");
    expect(html).toContain("group-open:rotate-90");
  });

  it("uses no em dashes", () => {
    for (const status of ["in_place", "gap", "accepted", "not_verified", "not_checked"] as const) {
      expect(render({ ...BASE, status })).not.toContain("—");
    }
  });

  // /findings has to honour ?practice=, or this link does nothing.
  // This pins the wiring end to end, against the REAL generated catalog (default param of
  // findingsForPractice), not a test fixture: the id this row emits in its href must resolve,
  // via the exact function app/(app)/findings/page.tsx calls, to findings from its own backing
  // check and nothing else.
  it("links to /app/findings?practice=<id>, and that id resolves to exactly this row's backing check", () => {
    const html = render({ ...BASE, status: "gap" });
    const m = html.match(/href="\/app\/findings\?practice=([^"]*)"/);
    expect(m).not.toBeNull();
    const practiceId = decodeURIComponent(m![1]!);
    expect(practiceId).toBe(BASE.id);

    const matching = { finding_id: "f1", agentId: "security-scanner", tags: ["check:cloudtrail_posture"] };
    const other = { finding_id: "f2", agentId: "security-scanner", tags: ["check:guardduty_enabled"] };
    const crossAgent = { finding_id: "f3", agentId: "iam-auditor", tags: ["check:cloudtrail_posture"] };
    const resolved = findingsForPractice([matching, other, crossAgent], practiceId);
    expect(resolved.map((f) => f.finding_id)).toEqual(["f1"]);
  });

  // applyFilters drops suppressed findings unless asked, and the
  // explorer reads showSuppressed off the URL, so an accepted row's evidence link without it
  // lands on "No findings match these filters" under a banner naming this very practice.
  it("asks the explorer to show suppressed findings when the practice is accepted", () => {
    const html = render({ ...BASE, status: "accepted" });
    expect(html).toContain('href="/app/findings?practice=cloudtrail-all-regions&amp;showSuppressed=1"');
  });

  it("does not ask for suppressed findings on any other status", () => {
    for (const status of ["in_place", "gap", "not_verified", "not_checked"] as const) {
      expect(render({ ...BASE, status })).not.toContain("showSuppressed");
    }
  });

  // A backing check planned only in us-east-1 never runs for a
  // customer scanning only their own regions. The row must say which claim went unverified.
  it("names a backing check that ran in no scanned region", () => {
    const html = render({
      ...BASE,
      status: "not_verified",
      checksNotRun: [
        { agentId: "reliability-scanner", agentLabel: "Resilience Auditor", check: "s3_versioning" },
      ],
    });
    expect(html).toContain(STATUS_LABEL.not_verified);
    expect(html).toContain("s3_versioning");
    expect(html).toContain("unverified");
  });

  it("says nothing about unverified checks when every backing check ran", () => {
    expect(render(BASE)).not.toContain("unverified");
  });
  it("gives a gap row its severity and the count of findings behind it", () => {
    const html = render({
      ...BASE,
      status: "gap",
      states: [{ ...BASE.states[0]!, status: "fail", findingsCount: 4, worstSeverity: "high" }],
    });
    // Matched as a TEXT NODE, not as a bare word: Tailwind ships `font-medium` and `text-low`
    // style class names, so a loose /high|medium|low/ assertion passes or fails on markup that
    // has nothing to do with severity.
    expect(html).toContain(">high<");
    expect(html).toContain("4 findings");
  });

  it("says finding in the singular", () => {
    const html = render({
      ...BASE,
      status: "gap",
      states: [{ ...BASE.states[0]!, status: "fail", findingsCount: 1, worstSeverity: "critical" }],
    });
    expect(html).toContain("1 finding<");
    expect(html).not.toContain("1 findings");
  });

  it("leaves an in-place row as one quiet line, with no severity and no count", () => {
    const html = render(BASE);
    expect(html).not.toMatch(/\d+ findings?</);
    expect(html).not.toMatch(/>(critical|high|medium|low|info)</);
  });

  it("offers no findings link where there are no findings, because it opened an empty list", () => {
    expect(render(BASE)).not.toContain("/findings");
    expect(render({ ...BASE, status: "not_verified" })).not.toContain("/findings");
  });

  it("marks only a gap as a failure, and leaves the word to a screen reader", () => {
    // A practice is worded as what should be true, so an unmarked gap reads as good news.
    const gap = render({ ...BASE, status: "gap" });
    expect(gap).toContain("bg-status-risk");
    expect(gap).toContain(`<span class="sr-only">${STATUS_LABEL.gap}</span>`);
    for (const status of ["in_place", "accepted", "not_verified", "not_checked"] as const) {
      expect(render({ ...BASE, status })).not.toContain("bg-status-risk");
    }
  });

  it("keeps the check names for Technical, except where they are all there is to say", () => {
    expect(render(BASE)).toContain("technical-only");
    expect(render({ ...BASE, status: "not_verified" })).not.toContain("technical-only");
  });

  it("shows no severity chip for a gap whose checks reported none", () => {
    // A check can fail with no worst_severity recorded (a pre-field run, or a failure with no
    // countable findings). Rendering an empty chip would imply a severity nothing reported.
    const html = render({
      ...BASE,
      status: "gap",
      states: [{ ...BASE.states[0]!, status: "fail", findingsCount: 0, worstSeverity: null }],
    });
    expect(html).toContain(STATUS_LABEL.gap);
    expect(html).not.toMatch(/>(critical|high|medium|low|info)</);
  });
});

// #503: the checks-not-run copy explained region planning for what can equally be an agent that
// is too old to plan the check at all.
describe("PracticeRowItem and a check that ran in no region", () => {
  const NOT_RUN: PracticeRow = {
    ...BASE,
    status: "not_verified",
    checksNotRun: [
      { agentId: "security-scanner", agentLabel: "Guardrail Auditor", check: "s3_posture" },
    ],
  };

  it("names the check and says the practice is unverified", () => {
    const html = renderToStaticMarkup(createElement(PracticeRowItem, { row: NOT_RUN }));
    expect(html).toContain("s3_posture");
    expect(html).toContain("unverified");
  });

  it("does NOT mention upgrading when the backing agent is not known to be behind", () => {
    const html = renderToStaticMarkup(
      createElement(PracticeRowItem, { row: NOT_RUN, outdatedAgents: new Set<string>() }),
    );
    expect(html).not.toMatch(/upgrade/i);
  });

  it("offers the upgrade when the backing agent IS behind", () => {
    const html = renderToStaticMarkup(
      createElement(PracticeRowItem, {
        row: NOT_RUN,
        outdatedAgents: new Set(["security-scanner"]),
      }),
    );
    expect(html).toMatch(/upgrade the agent/i);
    // The region-planning cause is still offered: being behind does not prove it is the reason.
    expect(html).toContain("No region scanned ran");
  });

  it("does not blame a DIFFERENT agent being behind", () => {
    const html = renderToStaticMarkup(
      createElement(PracticeRowItem, { row: NOT_RUN, outdatedAgents: new Set(["iam-auditor"]) }),
    );
    expect(html).not.toMatch(/upgrade/i);
  });

});

// ---- #903: refused reads ----
describe("PracticeRowItem refused reads", () => {
  const state = (
    region: string,
    status: "error" | "fail",
    unread?: Record<string, number>,
  ): PracticeRow["states"][number] => ({
    agentId: "reliability-scanner",
    agentLabel: "Reliability",
    check: "s3_versioning",
    region,
    status,
    findingsCount: status === "fail" ? 1 : 0,
    worstSeverity: null,
    ...(unread ? { unread } : {}),
  });
  const row = (states: PracticeRow["states"], status: PracticeRow["status"]): PracticeRow => ({
    ...BASE,
    status,
    states,
  });
  const SENTENCE =
    "The scanning role was refused s3:GetBucketVersioning on 3 resources in eu-west-1, us-east-1. " +
    "Allow these reads, wherever the refusal comes from (the role&#x27;s policy, an SCP, a permissions boundary or a resource policy), and the next run will check those resources.";

  it("says couldn't read for a refused error and could not run for any other", () => {
    const refused = render(row([state("us-east-1", "error", { "a:B": 1 })], "not_verified"));
    expect(refused).toContain("couldn&#x27;t read");
    expect(refused).not.toContain("could not run");
    const plain = render(row([state("us-east-1", "error")], "not_verified"));
    expect(plain).toContain("could not run");
    expect(plain).not.toContain("couldn&#x27;t read");
  });

  it("renders both strings for one of each in different regions", () => {
    const html = render(
      row(
        [state("us-east-1", "error", { "a:B": 1 }), state("eu-west-1", "error")],
        "not_verified",
      ),
    );
    expect(html).toContain("couldn&#x27;t read");
    expect(html).toContain("could not run");
  });

  it("renders the refused sentence with sums and sorted regions", () => {
    const html = render(
      row(
        [
          state("us-east-1", "error", { "s3:GetBucketVersioning": 2 }),
          state("eu-west-1", "error", { "s3:GetBucketVersioning": 1 }),
        ],
        "not_verified",
      ),
    );
    expect(html).toContain(SENTENCE);
  });

  it("joins several actions with a semicolon and uses the singular", () => {
    const html = render(
      row([state("us-east-1", "error", { "a:B": 1, "c:D": 2 })], "not_verified"),
    );
    expect(html).toContain("was refused a:B on 1 resource in us-east-1; c:D on 2 resources in us-east-1.");
  });

  it("renders the same sentence on a gap row", () => {
    const html = render(
      row(
        [
          state("us-east-1", "fail", { "s3:GetBucketVersioning": 3 }),
          state("eu-west-1", "error", { "s3:GetBucketVersioning": 1 }),
        ],
        "gap",
      ),
    );
    expect(html).toContain("The scanning role was refused s3:GetBucketVersioning on 4 resources");
  });

  it("calls a key with no colon a call, not an IAM action", () => {
    const html = render(row([state("us-east-1", "error", { ListBuckets: 1 })], "not_verified"));
    expect(html).toContain("The scanning role was refused the ListBuckets call on 1 resource in us-east-1.");
    expect(html).not.toContain("refused ListBuckets");
  });

  it("keeps a key with a colon as the bare action", () => {
    const html = render(row([state("us-east-1", "error", { "s3:ListBucket": 1 })], "not_verified"));
    expect(html).toContain("was refused s3:ListBucket on 1 resource");
  });

  it("renders no refusal sentence when nothing was refused", () => {
    expect(render(BASE)).not.toContain("was refused");
  });
});
