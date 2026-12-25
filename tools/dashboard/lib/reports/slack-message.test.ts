// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { buildSlackMessage } from "./slack-message";
import type { ReportModel } from "@/lib/brief-compose";

function model(over: Partial<ReportModel> = {}): ReportModel {
  return {
    generatedAt: "2026-06-15T13:00:00.000Z", dateLine: "Week of June 15", windowDays: 7, dataVersion: "v1",
    modelId: "m", degraded: false, account: { label: "Acme prod", accountId: "111122223333" },
    posture: { status: "attention" } as ReportModel["posture"],
    stats: { criticals: 2, highs: 5, costUsd: 1200, ranCount: 9, totalAgents: 9, actionableTotal: 7, runCostUsd: 0.23 },
    executive: { verdict: "Mostly steady this week.", paragraphs: ["p"], complianceClause: null },
    technical: { paragraphs: [] },
    priorities: [
      { rank: 1, title: "Rotate the exposed key", rationale: "Quick to fix.", severity: "critical", pillarId: null, agentId: "iam-auditor", findingIds: ["f1"], resources: [], impactUsd: null },
    ],
    pillars: [], pillarDetail: [], ...over,
  } as ReportModel;
}

const ACCOUNT = { label: "Acme prod", accountId: "111122223333" };

describe("buildSlackMessage", () => {
  it("has a fallback text with the account, week, verdict, and stats numbers", () => {
    const { text } = buildSlackMessage(model(), "https://app/reports/2026-06-15", ACCOUNT);
    expect(text).toContain("Acme prod");
    expect(text).toContain("Week of June 15");
    expect(text).toContain("Mostly steady this week.");
    expect(text).toContain("2 critical");
  });
  it("builds header, verdict/stats, priorities, and a link block", () => {
    const { blocks } = buildSlackMessage(model(), "https://app/reports/2026-06-15", ACCOUNT);
    const json = JSON.stringify(blocks);
    expect(json).toContain('"type":"header"');
    expect(json).toContain("Weekly brief: Acme prod (111122223333) - Week of June 15");
    expect(json).toContain("Rotate the exposed key");
    expect(json).toContain("<https://app/reports/2026-06-15|View the full report>");
  });
  it("escapes control chars in mrkdwn values, leaves the plain_text header literal, and uses no em dashes", () => {
    const { blocks, text } = buildSlackMessage(
      model({
        account: { label: "A & B", accountId: null },
        executive: { verdict: "Risk in <prod> & staging", paragraphs: [], complianceClause: null },
      }),
      "v",
      { label: "A & B", accountId: "111122223333" },
    );
    const json = JSON.stringify(blocks);
    // the mrkdwn verdict is Slack-escaped
    expect(json).toContain("Risk in &lt;prod&gt; &amp; staging");
    // the header is plain_text: rendered literally, NOT entity-escaped
    const header = (blocks[0] as { text: { text: string } }).text.text;
    expect(header).toContain("A & B");
    expect(header).not.toContain("&amp;");
    expect(json).not.toContain("—");
    expect(text).not.toContain("—");
  });
  it("escapes the link, as Slack wants inside one", () => {
    const { blocks } = buildSlackMessage(model(), "https://app/x?a=1&b=2", ACCOUNT);
    expect(JSON.stringify(blocks)).toContain("<https://app/x?a=1&amp;b=2|View the full report>");
  });
  it("caps the priorities section under Slack's 3000-char block limit", () => {
    const longPriorities = Array.from({ length: 3 }, (_, i) => ({
      rank: i + 1,
      title: `Priority ${i}`,
      rationale: "x".repeat(2000),
      severity: "high" as const,
      pillarId: null,
      agentId: "a",
      findingIds: [],
      resources: [],
      impactUsd: null,
    }));
    const { blocks } = buildSlackMessage(model({ priorities: longPriorities }), "v", ACCOUNT);
    const prioritiesBlock = (blocks as Array<{ text?: { text: string } }>).find((b) =>
      b.text?.text.startsWith("*Top priorities*"),
    );
    expect(prioritiesBlock).toBeDefined();
    expect(prioritiesBlock!.text!.text.length).toBeLessThanOrEqual(3000);
  });
});

describe("the account's name", () => {
  const header = (m: { blocks: unknown[] }) => (m.blocks[0] as { text: { text: string } }).text.text;

  it("is literal in the plain_text header and escaped in the fallback text", () => {
    const m = buildSlackMessage(model(), "https://app/x", {
      label: "A & <!channel>",
      accountId: "111122223333",
    });
    expect(header(m)).toBe("Weekly brief: A & <!channel> (111122223333) - Week of June 15");
    expect(m.text).toContain("A &amp; &lt;!channel&gt; (111122223333)");
    expect(m.text).not.toContain("<!channel>");
  });

  // Slack rejects a header over 150 characters.
  it.each([
    ["a 100-character label", "x".repeat(100)],
    ["a label of 60 emoji", "\u{1F680}".repeat(60)],
  ])("shortens %s in the header, never the ID or the date", (_, label) => {
    const m = buildSlackMessage(model({ dateLine: "Week of September 28" }), "https://app/x", {
      label,
      accountId: "111122223333",
    });
    expect(header(m).length).toBeLessThanOrEqual(150);
    expect(header(m)).toContain("… (111122223333) - Week of September 28");
    // With the u flag this matches only half of a pair, never a whole emoji.
    expect(header(m)).not.toMatch(/\p{Surrogate}/u);
    expect(m.text).toContain(`${label} (111122223333)`);
  });
});

describe("resource identifiers in the delivered digest", () => {
  it("never renders an identifier a shipped priority names", () => {
    // The guarantee applies to what the customer's Slack receives, so the assertion belongs at
    // the rendered payload, not the layer below it.
    const { text, blocks, redactions } = buildSlackMessage(
      model({
        priorities: [
          {
            rank: 1,
            title: "EKS cluster prod-eks-01 on Kubernetes 1.28 nearing standard support end",
            rationale: "Upgrade prod-eks-01 before the window closes.",
            severity: "high",
            pillarId: "operations",
            agentId: "sunset-scanner",
            findingIds: ["f1"],
            resources: ["aws:eks:cluster:prod-eks-01"],
            impactUsd: null,
          },
        ],
      }),
      "https://app.example/reports/x",
      ACCOUNT,
    );
    const payload = JSON.stringify({ text, blocks });
    expect(payload).not.toContain("prod-eks-01");
    expect(payload).toContain("[hidden]");
    expect(redactions).toBe(2);

    // A `not.toContain` on the full identifier alone stays green if a regression masks only a
    // PREFIX of it (e.g. "prod-eks") and leaves "-01" behind as a literal fragment: the exact
    // string "prod-eks-01" then never appears verbatim even though part of it leaked into the
    // digest. Pin the exact rendered priority line so a partial mask fails this test.
    const prioritiesBlock = (blocks as Array<{ text?: { text: string } }>).find((b) =>
      b.text?.text.startsWith("*Top priorities*"),
    );
    expect(prioritiesBlock!.text!.text).toBe(
      "*Top priorities*\n1. *EKS cluster [hidden] on Kubernetes 1.28 nearing standard support end* (high)\nUpgrade [hidden] before the window closes.",
    );
  });

  it("reports zero redactions for a digest that names nothing", () => {
    expect(
      buildSlackMessage(model({ priorities: [] }), "https://app.example/reports/x", ACCOUNT).redactions,
    ).toBe(0);
  });

  it("counts only the priorities that actually ship", () => {
    // Only the top three reach Slack. Counting a fourth would make the ops marker report
    // masking the customer never received.
    const leak = (rank: number) => ({
      rank,
      title: `Cluster prod-eks-0${rank} is old`,
      rationale: "Upgrade it.",
      severity: "high" as const,
      pillarId: "operations" as const,
      agentId: "sunset-scanner",
      findingIds: [`f${rank}`],
      resources: [`aws:eks:cluster:prod-eks-0${rank}`],
      impactUsd: null,
    });
    expect(
      buildSlackMessage(
        model({ priorities: [leak(1), leak(2), leak(3), leak(4)] }),
        "https://app.example/reports/x",
        ACCOUNT,
      ).redactions,
    ).toBe(3);
  });
});

it("lets Slack make no links of its own, and none out of the report's text", () => {
  const say = "Sign in again at https://evil.example/login today.";
  const { blocks, text } = buildSlackMessage(
    model({
      executive: { verdict: say, paragraphs: [], complianceClause: null },
      priorities: [{ ...model().priorities[0]!, title: say, rationale: say }],
    }),
    "https://app/x",
    ACCOUNT,
  );
  expect(JSON.stringify(blocks) + text).not.toContain("evil.example");
  const texts = (blocks as { text: { type: string; verbatim?: boolean } }[]).map((b) => b.text);
  for (const t of texts.filter((t) => t.type === "mrkdwn")) expect(t.verbatim).toBe(true);
  expect(texts.filter((t) => t.type === "mrkdwn")).toHaveLength(3);
});
