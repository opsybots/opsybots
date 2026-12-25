// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it, vi } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { Acceptance } from "@/lib/suppression-overlay";
import { formatDateOnly } from "@/lib/format";
import { executive, textOf } from "@/test/markup";

// The provider imports a server action, which reaches the tenancy database.
vi.mock("@/app/(app)/agents/[agent_id]/suppressions/actions", () => ({ addSuppression: vi.fn() }));

const { SuppressionStrip } = await import("./suppression-strip");
const { SuppressFromFindingProvider } = await import("@/components/suppressions/suppress-from-finding");

// The date's wording follows the machine's locale, so the expected text takes it from the formatter.
const sep1 = formatDateOnly("2026-09-01");
const nov2 = formatDateOnly("2026-11-02");
const may1 = formatDateOnly("2027-05-01");

function acceptance(over: Partial<Acceptance> = {}): Acceptance {
  return {
    state: "all",
    reason: null,
    by: null,
    on: null,
    until: null,
    leftOutNextRun: false,
    originalSeverity: null,
    names: [],
    notListed: [],
    ...over,
  };
}

const all = acceptance({ by: "sam", on: "2026-09-01", reason: "Public downloads, by design" });
const some = acceptance({
  state: "some",
  by: "sam",
  on: "2026-11-02",
  until: "2027-05-01",
  reason: "Two log buckets cannot log to themselves.",
  names: ["acme-access-logs", "acme-cf-logs"],
});
const removed = acceptance({ state: "removed" });
const buckets = (n: number) => Array.from({ length: n }, (_, i) => `b-${i + 1}`);

type Props = Parameters<typeof SuppressionStrip>[0];
function strip(a: Acceptance, over: Partial<Props> = {}) {
  return createElement(SuppressionStrip, {
    acceptance: a,
    type: "aws:s3:bucket",
    total: 23,
    suppressed: a.names.length,
    agentName: "Security Scanner",
    agentId: "security-scanner",
    ...over,
  });
}
const render = (a: Acceptance, over?: Partial<Props>) => renderToStaticMarkup(strip(a, over));
// A viewer's strip ends in the space that would set Change apart from the text.
const words = (a: Acceptance, over?: Partial<Props>) => textOf(render(a, over)).trimEnd();

const because = "Two log buckets cannot log to themselves.";
const rows: [string, Acceptance, Partial<Props>, string][] = [
  [
    "all, with what it was",
    { ...all, originalSeverity: "medium" },
    {},
    `Suppressed by sam on ${sep1}, with no end date. Public downloads, by design. It was medium.`,
  ],
  [
    "all, drop",
    { ...all, leftOutNextRun: true },
    {},
    `Suppressed by sam on ${sep1}, with no end date. Public downloads, by design. The next Security Scanner run leaves it out.`,
  ],
  [
    "some",
    some,
    {},
    `2 of 23 suppressed by sam on ${nov2}, until ${may1}. ${because} Left out: acme-access-logs, acme-cf-logs.`,
  ],
  [
    "some, no date added",
    { ...some, on: null },
    {},
    `2 of 23 suppressed by sam, until ${may1}. ${because} Left out: acme-access-logs, acme-cf-logs.`,
  ],
  [
    "some, exactly five names",
    { ...some, names: buckets(5) },
    {},
    `5 of 23 suppressed by sam on ${nov2}, until ${may1}. ${because} Left out: b-1, b-2, b-3, b-4, b-5.`,
  ],
  [
    "some, more than five names",
    { ...some, names: buckets(17) },
    {},
    `17 of 23 suppressed by sam on ${nov2}, until ${may1}. ${because} Left out: b-1, b-2, b-3, b-4, b-5 and 12 more.`,
  ],
  [
    "some, one of them found twice",
    { ...some, names: ["sg-1"] },
    { suppressed: 2, total: 3 },
    `2 of 3 suppressed by sam on ${nov2}, until ${may1}. ${because} Left out: sg-1.`,
  ],
  [
    "some, more than five names, each found twice",
    { ...some, names: buckets(7) },
    { suppressed: 14 },
    `14 of 23 suppressed by sam on ${nov2}, until ${may1}. ${because} Left out: b-1, b-2, b-3, b-4, b-5 and 2 more.`,
  ],
  [
    "some, with what it was",
    { ...some, originalSeverity: "medium" },
    {},
    `2 of 23 suppressed by sam on ${nov2}, until ${may1}. ${because} Left out: acme-access-logs, acme-cf-logs. It was medium, and the next Security Scanner run restores that.`,
  ],
  [
    "some, none of them listed",
    { ...some, names: [], notListed: ["acme-old-logs"] },
    {},
    `Suppressed for other resources by sam on ${nov2}, until ${may1}. ${because} This finding does not list acme-old-logs.`,
  ],
  [
    "some, many not listed",
    { ...some, names: [], notListed: buckets(7) },
    {},
    `Suppressed for other resources by sam on ${nov2}, until ${may1}. ${because} This finding does not list b-1, b-2, b-3, b-4, b-5 and 2 more.`,
  ],
  [
    "some, no resource known",
    { ...some, on: null, names: [] },
    {},
    `Suppressed for other resources by sam, until ${may1}. ${because}`,
  ],
  [
    "removed, with what it was",
    { ...removed, originalSeverity: "medium" },
    {},
    "No longer suppressed. It was medium, and the next Security Scanner run restores that.",
  ],
  ["removed", removed, {}, "No longer suppressed. All 23 buckets are open again."],
  ["removed, one resource", removed, { total: 1 }, "No longer suppressed."],
  ["removed, no resource", removed, { total: 0 }, "No longer suppressed."],
  [
    "no author or reason",
    { ...all, by: null, reason: null },
    {},
    `Suppressed on ${sep1}, with no end date.`,
  ],
  // Nothing was recorded, so whether it ends is not known.
  ["nothing recorded", acceptance(), {}, "Suppressed."],
  [
    "a date that cannot be read",
    { ...all, on: "soon", until: "later" },
    {},
    "Suppressed by sam. Public downloads, by design.",
  ],
  [
    "a reason that asks",
    { ...all, reason: "Why not?" },
    {},
    `Suppressed by sam on ${sep1}, with no end date. Why not?`,
  ],
];

describe("SuppressionStrip", () => {
  it.each(rows)("%s", (_, a, over, text) => {
    expect(words(a, over)).toBe(text);
  });

  it.each(rows)("%s, on a single run's page, says nothing about the next run", (_, a, over) => {
    const text = words(a, { ...over, singleRun: true });
    expect(text).not.toContain("next");
    expect(text).not.toContain("\u2014");
    if (a.originalSeverity) expect(text.endsWith(" It was medium.")).toBe(true);
  });

  it.each(rows)("%s reads the same in Executive", (_, a, over) => {
    const html = render(a, over);
    expect(executive(html)).toBe(html);
  });

  it.each([
    ["all", all, true],
    ["some", some, true],
    ["removed", removed, false],
  ])("offers an editor Change when the state is %s", (_, a, offered) => {
    const html = renderToStaticMarkup(
      createElement(SuppressFromFindingProvider, { accountId: null, defaultAddedBy: "sam", children: strip(a) }),
    );
    expect(/ <a [^>]*href="[^"]*\/agents\/security-scanner\/suppressions"[^>]*>Change<\/a>/.test(html)).toBe(
      offered,
    );
    expect(render(a)).not.toContain("Change");
  });

  it("sets the opening words in bold and the names in the code font", () => {
    const html = render(some);
    expect(html).toMatch(/<span class="font-semibold">2 of 23 suppressed<\/span>/);
    expect(html).toMatch(/<code class="font-mono wrap-anywhere">acme-cf-logs<\/code>/);
  });
});
