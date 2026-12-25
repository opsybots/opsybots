// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { describe, it, expect, vi } from "vitest";
import { createElement, isValidElement, type ReactElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { SlimFinding } from "@/lib/findings-slice";
import type { FindingDetail } from "@/app/(app)/findings/actions";
import type { Finding } from "@/lib/schema/findings";
import type { Suppression } from "@/lib/schema/suppressions";
import { acceptanceOf, foundResourceIds, type Acceptance } from "@/lib/suppression-overlay";
import { affectedTotal } from "@/lib/findings";
import { executive, textOf } from "@/test/markup";

// The provider imports a server action, which reaches the tenancy database.
vi.mock("@/app/(app)/agents/[agent_id]/suppressions/actions", () => ({ addSuppression: vi.fn() }));

const { FindingDetailBody } = await import("@/components/findings/finding-detail-body");
const { SuppressAction } = await import("@/components/suppressions/suppress-action");
const { SuppressFromFindingProvider } = await import("@/components/suppressions/suppress-from-finding");
const { prefillFrom } = await import("@/components/suppressions/suppression-form");

const buckets = (n: number) => Array.from({ length: n }, (_, i) => `bucket-${i + 1}`);

function slim(over: Partial<SlimFinding> = {}): SlimFinding {
  return {
    finding_id: "id-under-test",
    runId: "run-a",
    agentId: "security-scanner",
    agentName: "Security Scanner",
    region: "us-east-1",
    severity: "medium",
    title: "23 buckets with no access logs",
    resource: { type: "aws:s3:bucket", ids: buckets(3), total_count: 23 },
    recommendation: { action_type: "manual_review", estimated_impact_usd_monthly: null },
    metadata: null,
    ...over,
  };
}

function detail(over: Partial<FindingDetail> = {}): FindingDetail {
  return {
    description: "These buckets record nobody who reads them.",
    recommendation: recommendation(),
    evidence: {},
    tags: [],
    resourceIds: buckets(23),
    region: "us-east-1",
    agentText: "the text",
    acceptance: null,
    confidence: "high",
    ...over,
  };
}

function recommendation(
  over: Partial<Finding["recommendation"]> = {},
): Finding["recommendation"] {
  return {
    summary: "Turn on access logs.",
    estimated_impact_usd_monthly: null,
    confidence: "high",
    action_type: "manual_review",
    ...over,
  };
}

function acceptance(over: Partial<Acceptance> = {}): Acceptance {
  return {
    state: "all",
    reason: "By design.",
    by: "sam",
    on: "2026-09-01",
    until: null,
    leftOutNextRun: false,
    originalSeverity: null,
    names: [],
    notListed: [],
    ...over,
  };
}

const ALL = acceptance();
const SOME = acceptance({ state: "some", names: ["bucket-1", "bucket-2"] });
const REMOVED = acceptance({ state: "removed", reason: null, by: null, on: null });

/** Everything an open finding can show. */
const FULL = detail({
  acceptance: ALL,
  tags: ["check:cloudtrail_posture", "a-distinctive-tag"],
  evidence: { query: "a-query", raw: "a line" },
});

interface Options {
  f?: SlimFinding;
  singleRun?: boolean;
}

// FindingDetailBody uses no hooks, so calling it as a plain function avoids JSX in a .test.ts file.
const body = (d: FindingDetail, { f = slim(), singleRun }: Options = {}) =>
  FindingDetailBody({ f, detail: d, agentId: f.agentId, singleRun });

/** As a viewer sees it: their page mounts no provider. */
const render = (d: FindingDetail, options?: Options) => renderToStaticMarkup(body(d, options));
const renderForEditor = (d: FindingDetail, options?: Options) =>
  renderToStaticMarkup(
    createElement(SuppressFromFindingProvider, { accountId: null, defaultAddedBy: "sam", children: body(d, options) }),
  );

const offersSuppress = (html: string) => /<button[^>]*>Suppress<\/button>/.test(html);
const offersChange = (html: string) => /<a [^>]*>Change<\/a>/.test(html);

function expectInOrder(html: string, parts: string[]) {
  const text = textOf(html);
  let from = 0;
  for (const part of parts) {
    const at = text.indexOf(part, from);
    expect(at, `"${part}" is missing, or comes too early`).toBeGreaterThan(-1);
    from = at + part.length;
  }
}

describe("the open finding, in order", () => {
  const parts = [
    "Suppressed",
    "What we found",
    "What to do",
    "Copy for your agent",
    "bucket-1",
    "Best practice",
  ];

  it("reads from the suppression to the evidence", () => {
    expectInOrder(render(FULL), [...parts, "How we checked"]);
  });

  it("is the same in Executive, without the evidence", () => {
    const html = executive(render(FULL));
    expectInOrder(html, parts);
    expect(html).not.toContain("How we checked");
  });

  it.each(["id-under-test", "a-distinctive-tag", "a-query", "How we checked", "Copy names"])(
    "keeps %s for Technical",
    (part) => {
      const html = render(FULL);
      expect(html).toContain(part);
      expect(executive(html)).not.toContain(part);
    },
  );

  it("gives each part a real heading", () => {
    const headings = [...render(FULL).matchAll(/<h3[^>]*>(.*?)<\/h3>/g)].map((m) => textOf(m[1]!));
    expect(headings).toEqual([
      "What we found",
      "What to do",
      "23 buckets in us-east-1",
      "Best practice",
    ]);
  });
});

describe("what we found and what to do", () => {
  const named = detail({
    description: "\n\n  First line about orders-db.\nSecond line.\n\n",
    recommendation: recommendation({ summary: " Turn on backups for orders-db.\n" }),
    resourceIds: ["orders-db"],
  });
  const paragraphAfter = (html: string, heading: string) =>
    new RegExp(`${heading}</h3><p([^>]*)>(.*?)</p>`, "s").exec(html)!;

  it("sets a listed resource's name in the code font", () => {
    for (const heading of ["What we found", "What to do"]) {
      expect(paragraphAfter(render(named), heading)[2]).toMatch(
        /<code class="[^"]*\bfont-mono\b[^"]*">orders-db<\/code>/,
      );
    }
  });

  it("keeps the description's line breaks, and no blank space at either end", () => {
    const [, attributes, text] = paragraphAfter(render(named), "What we found");
    expect(attributes).toContain("whitespace-pre-line");
    expect(textOf(text!)).toBe("First line about orders-db.\nSecond line.");
    expect(textOf(paragraphAfter(render(named), "What to do")[2]!)).toBe("Turn on backups for orders-db.");
  });
});

const LOW = "Low confidence. Check it before you act.";

describe("confidence", () => {
  it("warns about a low one, in both modes", () => {
    expect(executive(render(detail({ confidence: "low" })))).toContain(LOW);
    expect(render(detail({ confidence: "high" }))).not.toContain(LOW);
  });

  // A scan that took resources off a finding wrote "low" over the real one.
  it("says nothing when it is unknown, whatever the recommendation holds", () => {
    const html = render(
      detail({ confidence: null, recommendation: recommendation({ confidence: "low" }) }),
    );
    expect(html).not.toMatch(/confidence/i);
    expect(html).toContain("Finding ID");
  });
});

describe("money", () => {
  const costing = (usd: number | null, over: Partial<FindingDetail> = {}) =>
    render(detail({ recommendation: recommendation({ estimated_impact_usd_monthly: usd }), ...over }));

  it("says what it saves, or what it costs, in both modes", () => {
    expect(executive(costing(-48))).toContain(">Saves about $48 a month<");
    expect(executive(costing(30))).toContain(">Cost impact: $30 a month<");
    expect(costing(null)).not.toContain("$");
  });

  it("stays on its own line beside a low confidence", () => {
    expect(costing(-48, { confidence: "low" })).toMatch(
      /<p[^>]*>Saves about \$48 a month<\/p><p[^>]*>Low confidence\. Check it before you act\.<\/p>/,
    );
  });
});

describe("Technical's folds", () => {
  const lines = (n: number) => Array.from({ length: n }, (_, i) => `line ${i + 1}`).join("\n");
  const labels = (evidence: FindingDetail["evidence"]) =>
    [...render(detail({ evidence })).matchAll(/<summary[^>]*>(.*?)<\/summary>/gs)].map((m) =>
      textOf(m[1]!).replace("›", ""),
    );
  const IDS = "Finding ID, type and tags";

  it.each([1, 138])("start closed, with %i lines of evidence", (n) => {
    const html = render(detail({ evidence: { raw: lines(n) } }));
    const tags = html.match(/<details[^>]*>/g);
    expect(tags).toHaveLength(2);
    for (const tag of tags!) expect(tag).not.toMatch(/\sopen\b/);
  });

  it.each<[string, FindingDetail["evidence"], string[]]>([
    ["138 lines", { raw: lines(138) }, ["How we checked, 138 lines of evidence", IDS]],
    ["one line, and a line break", { raw: "one\n" }, ["How we checked, 1 line of evidence", IDS]],
    ["an object", { query: "q", raw: { a: 1 } }, ["How we checked, 3 lines of evidence", IDS]],
    ["only a query", { query: "q", raw: null }, ["How we checked", IDS]],
    ["only a stored file", { s3_ref: "s3://b/k" }, ["How we checked", IDS]],
    ["neither", { query: null, raw: null, s3_ref: null }, [IDS]],
    ["empty text", { raw: "" }, [IDS]],
  ])("are named for what is in them: %s", (_, evidence, expected) => {
    expect(labels(evidence)).toEqual(expected);
  });

  it("points to a stored evidence file", () => {
    const html = render(detail({ evidence: { s3_ref: "s3://acme-evidence/run.json" } }));
    expect(textOf(html)).toContain("Full evidence file");
    expect(html).toContain("s3://acme-evidence/run.json");
  });

  it("scroll long evidence in a box that takes the focus and has a label", () => {
    const pre = /<pre([^>]*)>/.exec(render(detail({ evidence: { raw: lines(138) } })))![1]!;
    expect(pre).toContain('tabindex="0"');
    expect(pre).toContain('role="region"');
    expect(pre).toMatch(/aria-label="[^"]+"/);
    for (const c of ["max-h-96", "overflow-auto", "bg-surface-2", "text-fg"]) expect(pre).toContain(c);
  });

  // The row around them is an open <details> too, so an unnamed group would turn both arrows.
  it("turn their own arrow only", () => {
    const html = render(FULL);
    expect(html.match(/group-open\/fold:rotate-90/g)).toHaveLength(2);
    expect(html).not.toMatch(/group-open:/);
  });

  it.each([
    ["manual_review", "Needs a person"],
    ["auto_remediable", "Can be automated"],
    ["informational", "For information"],
  ] as const)("say %s in words", (action_type, words) => {
    const html = render(detail({ recommendation: recommendation({ action_type }) }));
    expect(html).toContain(`>${words}<`);
    expect(html).not.toContain(action_type);
  });

  it("give the type, the confidence and every tag as text", () => {
    const text = textOf(render(detail({ tags: ["prod", "check:s3"], confidence: "medium" })));
    for (const part of ["aws:s3:bucket", "Confidencemedium", "prod, check:s3"]) {
      expect(text).toContain(part);
    }
  });
});

describe("the buttons", () => {
  const CLEARS = "Once fixed, this clears after the next Security Scanner run.";

  it("offers an editor Suppress on an open finding", () => {
    const html = renderForEditor(detail());
    expect(offersSuppress(html)).toBe(true);
    expect(offersChange(html)).toBe(false);
    expect(html).toContain(CLEARS);
  });

  it("offers Change on a suppressed one, which fixing does not clear", () => {
    const html = renderForEditor(detail({ acceptance: ALL }));
    expect(offersChange(html)).toBe(true);
    expect(offersSuppress(html)).toBe(false);
    expect(html).not.toContain("Once fixed");
  });

  it("offers Change on a partly suppressed one, which is still open", () => {
    const html = renderForEditor(detail({ acceptance: SOME }));
    expect(offersChange(html)).toBe(true);
    expect(offersSuppress(html)).toBe(false);
    expect(html).toContain(CLEARS);
  });

  it("offers Suppress again once the suppression is gone", () => {
    const html = renderForEditor(detail({ acceptance: REMOVED }));
    expect(offersSuppress(html)).toBe(true);
    expect(offersChange(html)).toBe(false);
    expect(html).toContain(CLEARS);
  });

  it.each([
    ["open", null],
    ["suppressed", ALL],
    ["partly suppressed", SOME],
    ["no longer suppressed", REMOVED],
  ])("offers a viewer neither, and leaves no gap (%s)", (_, a) => {
    for (const agentText of ["the text", null]) {
      const html = render(detail({ acceptance: a, agentText }));
      expect(offersSuppress(html)).toBe(false);
      expect(offersChange(html)).toBe(false);
      // A live region is empty on purpose.
      expect(html).not.toMatch(/<div(?![^>]*aria-live)[^>]*><\/div>/);
    }
  });

  it("leaves an editor Suppress when there is nothing to copy", () => {
    const html = renderForEditor(detail({ agentText: null }));
    expect(html).not.toContain("Copy for your agent");
    expect(html).not.toContain("The copy includes");
    expect(offersSuppress(html)).toBe(true);
  });
});

/** What the resource list says, one entry for each line of it. */
const listed = (html: string) =>
  [...html.matchAll(/<li[^>]*>(.*?)<\/li>/gs)].map((m) => textOf(m[1]!));

type El = ReactElement<{ children?: ReactNode; f?: Finding }>;
function elements(node: ReactNode): El[] {
  if (Array.isArray(node)) return node.flatMap(elements);
  if (!isValidElement(node)) return [];
  const el = node as El;
  return [el, ...elements(el.props.children)];
}

describe("the resources", () => {
  // Runs from before v0.15.0 recorded no total, so the row counted only what the scan had left.
  const before = slim({ resource: { type: "aws:s3:bucket", ids: buckets(3), total_count: 21 } });

  it("offers every name to the suppress form once a partial suppression is gone", () => {
    const tree = body(detail({ acceptance: REMOVED }), { f: before });
    const actions = elements(tree).filter((el) => el.type === SuppressAction);
    expect(actions).toHaveLength(1);
    expect(prefillFrom(actions[0]!.props.f!)).toEqual({
      finding_id: "id-under-test",
      resource_ids: buckets(23),
      total: 23,
    });
  });

  it("counts the suppressed ones in the total, and lists only the open ones", () => {
    const html = render(detail({ acceptance: SOME }), { f: before });
    expect(textOf(html)).toContain("21 of 23 buckets still open");
    const items = listed(html);
    expect(items).toHaveLength(21);
    expect(items.some((t) => /^bucket-[12]\b/.test(t))).toBe(false);
  });

  it("puts the ones the recommendation names first", () => {
    const html = render(
      detail({ recommendation: recommendation({ summary: "Start with bucket-9." }) }),
    );
    expect(textOf(/<li[^>]*>(.*?)<\/li>/s.exec(html)![1]!)).toMatch(/^bucket-9\b/);
  });

  it("says why a finding with every listed resource suppressed stays open", () => {
    const html = render(
      detail({
        resourceIds: buckets(200),
        acceptance: acceptance({ state: "some", names: buckets(200) }),
      }),
      { f: slim({ resource: { type: "aws:s3:bucket", ids: [], total_count: 214 } }) },
    );
    expect(executive(html)).toContain(
      "All 200 listed resources are suppressed. The scan found 14 more than it can list, so this finding stays open.",
    );
  });
});

// A security group finding lists one ID for each open rule, so a group open on two ports is there
// twice. These go from what a run stores to what a person reads.
describe("a finding that lists one name twice", () => {
  const TODAY = "2026-12-22";
  const entry = (...resource_ids: string[]): Suppression => ({
    finding_id: "sg",
    mode: "ack",
    resource_ids,
    reason: "By design.",
    added_by: "sam",
    added_at: "2026-09-01",
    expires_at: null,
  });
  const found = (ids: string[], total_count: number, metadata: Finding["metadata"] = null): Finding => ({
    finding_id: "sg",
    severity: "high",
    title: "3 security group rules open to the internet",
    description: "Anyone can reach these.",
    resource: { type: "aws:ec2:security-group-rule", ids, region: "us-east-1", total_count },
    evidence: {},
    recommendation: recommendation(),
    tags: [],
    metadata,
  });
  const before = found(["sg-1", "sg-1", "sg-2"], 3);
  // What a run stores after taking sg-1 off.
  const after = found(["sg-2"], 3, {
    partially_suppressed: true,
    suppression: { reason: "By design.", added_by: "sam", removed_resource_ids: ["sg-1", "sg-1"] },
  });

  function open(stored: Finding, suppressions: Suppression[] | null) {
    const { type, ids } = stored.resource;
    const html = render(
      detail({
        resourceIds: foundResourceIds(stored),
        acceptance: acceptanceOf(stored, suppressions, TODAY),
      }),
      { f: slim({ resource: { type, ids, total_count: affectedTotal(stored.resource) } }) },
    );
    return { text: textOf(html), names: listed(html).map((t) => t.split(" ")[0]) };
  }

  it.each<[string, Finding, Suppression[] | null]>([
    ["suppressed since the scan", before, [entry("sg-1")]],
    ["suppressed by the scan", after, [entry("sg-1")]],
    ["the file cannot be read", after, null],
  ])("counts both and names it once: %s", (_, stored, suppressions) => {
    const { text, names } = open(stored, suppressions);
    expect(text).toContain("2 of 3 suppressed");
    expect(text).toContain("Left out: sg-1.");
    expect(text).toContain("1 of 3 security group rules still open");
    expect(names).toEqual(["sg-2"]);
  });

  it("lists it as often as it counts it while it is open", () => {
    const { text, names } = open(before, [entry("sg-2")]);
    expect(text).toContain("1 of 3 suppressed");
    expect(text).toContain("2 of 3 security group rules still open");
    expect(names).toEqual(["sg-1", "sg-1"]);
  });

  it("counts every one again once the suppression is gone", () => {
    const { text, names } = open(after, []);
    expect(text).toContain("All 3 security group rules are open again.");
    expect(text).toContain("3 security group rules in us-east-1");
    expect([...names].sort()).toEqual(["sg-1", "sg-1", "sg-2"]);
  });

  it("is suppressed whole when that is its only name", () => {
    const { text, names } = open(found(["sg-1", "sg-1"], 2), [entry("sg-1")]);
    expect(text).toMatch(/^Suppressed by sam/);
    expect(text).toContain("2 security group rules in us-east-1");
    expect(names).toEqual(["sg-1", "sg-1"]);
  });

  it("keeps the count true when the scan found more than it lists", () => {
    const { text, names } = open(found(["sg-1", "sg-1", "sg-2"], 5), [entry("sg-1")]);
    expect(text).toContain("2 of 5 suppressed");
    expect(text).toContain("3 of 5 security group rules still open");
    expect(text).toContain("The first 3 of 5 are listed.");
    expect(names).toEqual(["sg-2"]);
  });
});

describe("the region in the heading", () => {
  it("is the finding's own, not the one the row fell back to", () => {
    const html = render(detail({ region: null }));
    expect(textOf(html)).toContain("23 buckets");
    expect(textOf(html)).not.toContain("in us-east-1");
    // The links still use the row's.
    expect(html).toContain("?region=us-east-1");
  });
});

describe("a single run's page", () => {
  it.each([
    ["open", null],
    ["suppressed", acceptance({ leftOutNextRun: true })],
    ["partly suppressed", { ...SOME, originalSeverity: "medium" as const }],
    ["no longer suppressed", { ...REMOVED, originalSeverity: "medium" as const }],
  ])("says nothing about the next run (%s)", (_, a) => {
    const d = detail({ acceptance: a });
    expect(render(d)).toContain("next Security Scanner run");
    expect(render(d, { singleRun: true })).not.toContain("next Security Scanner run");
  });
});

describe("FindingDetailBody practice link", () => {
  it("names the practice the finding belongs to and links there, in both modes", () => {
    // Closes the spine's one-way-ness: /practices linked down to its findings, nothing linked up.
    const html = render(detail({ tags: ["check:cloudtrail_posture"] }));
    expect(executive(html)).toContain('href="/app/practices"');
  });

  it("says nothing about practices when the finding backs none", () => {
    const html = render(detail({ tags: ["prod"] }));
    expect(html).not.toContain('href="/app/practices"');
    expect(html).not.toContain("Best practice");
  });

  it("says nothing when the check belongs to a different agent", () => {
    const html = render(detail({ tags: ["check:cloudtrail_posture"] }), {
      f: slim({ agentId: "cost-watchdog" }),
    });
    expect(html).not.toContain('href="/app/practices"');
  });
});

describe("FindingDetailBody console links", () => {
  it("links an allowlisted resource id into the AWS console", () => {
    const html = render(detail({ resourceIds: ["i-0abc"] }), {
      f: slim({
        resource: { type: "aws:ec2:instance", ids: [], total_count: 1 },
        region: "eu-west-1",
      }),
    });
    expect(html).toContain("eu-west-1.console.aws.amazon.com/ec2");
    expect(html).toContain("i-0abc");
    // Leaves the app for a different origin.
    expect(html).toContain('rel="noreferrer noopener"');
  });

  it("leaves a non-allowlisted resource id as plain text rather than guessing a URL", () => {
    const html = render(detail({ resourceIds: ["compute-coverage"] }), {
      f: slim({ resource: { type: "aws:savingsplans:coverage", ids: [], total_count: 1 } }),
    });
    expect(html).toContain("compute-coverage");
    expect(html).not.toContain("console.aws.amazon.com");
  });
});

it("keeps the query in How we checked to a readable line", () => {
  const src = readFileSync(new URL("./finding-folds.tsx", import.meta.url), "utf8");
  expect(src).toMatch(/<p className="max-w-\[80ch\] [^"]*">\{query\}<\/p>/);
});
