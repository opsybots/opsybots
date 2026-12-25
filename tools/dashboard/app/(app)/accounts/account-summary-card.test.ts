// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import type { ReactElement } from "react";
import { AccountSummaryCard } from "./account-summary-card";
import type { AgentHealthRow } from "@/lib/fleet/health";

/** Every href anywhere in the returned tree. */
function hrefs(node: unknown): string[] {
  if (!node || typeof node !== "object") return [];
  if (Array.isArray(node)) return node.flatMap(hrefs);
  const el = node as ReactElement<Record<string, unknown>>;
  const props = (el.props ?? {}) as Record<string, unknown>;
  const own = typeof props.href === "string" ? [props.href] : [];
  return [...own, ...hrefs(props.children)];
}

/** The element a function component in this file (HealthBadge) renders, so its output is visible:
 *  without this the badge's label never reached `text`, and no test could see it. */
function rendered(el: ReactElement<Record<string, unknown>>): unknown {
  return typeof el.type === "function" ? (el.type as (p: unknown) => unknown)(el.props) : null;
}

/** Every string rendered anywhere in the tree, joined, with runs of whitespace collapsed. */
function text(node: unknown): string {
  return rawText(node).replace(/\s+/g, " ").trim();
}

function rawText(node: unknown): string {
  if (node === null || node === undefined || typeof node === "boolean") return "";
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(rawText).join(" ");
  const el = node as ReactElement<Record<string, unknown>>;
  if (typeof el.type === "function") return rawText(rendered(el));
  const props = (el.props ?? {}) as Record<string, unknown>;
  return rawText(props.children);
}

/** className of the element whose only child is exactly `want`, or undefined if none is. */
function classOf(node: unknown, want: string): string | undefined {
  if (!node || typeof node !== "object") return undefined;
  if (Array.isArray(node)) {
    for (const n of node) {
      const c = classOf(n, want);
      if (c !== undefined) return c;
    }
    return undefined;
  }
  const el = node as ReactElement<Record<string, unknown>>;
  if (typeof el.type === "function") return classOf(rendered(el), want);
  const props = (el.props ?? {}) as Record<string, unknown>;
  if (props.children === want) return String(props.className ?? "");
  return classOf(props.children, want);
}

const ACCOUNT = {
  accountId: "123456789012",
  label: "Acme prod",
  region: "us-east-1",
  status: "active",
  enabledAgents: null,
  managedByStack: null,
};

function health(over = {}) {
  return {
    rows: [],
    badge: "ok" as const,
    summary: [
      { text: "9 agents", tone: "muted" as const },
      { text: "last scan 8h ago", tone: "muted" as const },
    ],
    severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    deployedConfig: { agentIds: [], regions: null, orgContext: null },
    inference: null,
    ...over,
  };
}

/** Minimal AgentHealthRow, used only to prove the card ignores these fields entirely. */
function agentRow(over: Partial<AgentHealthRow> = {}): AgentHealthRow {
  return {
    agentId: "cost-watchdog",
    displayName: "Cost Watchdog",
    operational: "ok",
    deployed: true,
    paused: false,
    scheduleSummary: "daily",
    deployedVersion: "0.32.0",
    artifactVersion: "0.32.0",
    upgradeAvailable: false,
    lastRunAgeMs: 1000,
    lastRunLabel: "8h ago",
    lastError: null,
    llmStatus: null,
    attention: false,
    rules: [],
    ...over,
  };
}

describe("AccountSummaryCard", () => {
  it("does not render Fleet's agent table", () => {
    // The whole point of the change: Connections is account lifecycle, Fleet is fleet state.
    // Assert on words the new card cannot contain in ANY casing. Do NOT assert on "Last scan":
    // the new summary line says "last scan 8h ago", so that assertion would pass only because of
    // a capital L, which is the kind of accidental guard this effort has already been bitten by
    // (a /critical|high|medium|low/i regex once matched Tailwind's own `font-medium`).
    const el = AccountSummaryCard({
      account: ACCOUNT,
      health: health({
        rows: [
          agentRow({}),
          agentRow({ agentId: "iam-auditor", displayName: "IAM Auditor" }),
        ],
      }),
      manageable: true,
      isAdmin: true,
    });
    expect(text(el)).not.toMatch(/version/i);
    expect(text(el)).not.toMatch(/schedule/i);
    // Two agents in the health rows, with distinctive displayNames (agentId is only ever a prop,
    // never a text child, so asserting on "iam-auditor" here could never fail even if a
    // regression re-rendered a per-agent table by displayName). Assert on the names that would
    // actually appear if the table came back.
    expect(text(el)).not.toContain("Cost Watchdog");
    expect(text(el)).not.toContain("IAM Auditor");
  });

  it("renders the summary line", () => {
    const el = AccountSummaryCard({
      account: ACCOUNT,
      health: health(),
      manageable: true,
      isAdmin: true,
    });
    expect(text(el)).toContain("9 agents · last scan 8h ago");
  });

  it("says the scanners are running normally, never \"Healthy\", even beside critical findings (#787)", () => {
    // The ok badge is operational: every agent deployed, scheduled and reporting. It says nothing
    // about findings, so the strongest health word in the product must not sit beside a
    // critical count.
    const el = AccountSummaryCard({
      account: ACCOUNT,
      health: health({
        summary: [
          { text: "9 agents", tone: "muted" as const },
          { text: "3 critical, 12 high findings", tone: "risk" as const },
        ],
      }),
      manageable: true,
      isAdmin: true,
    });
    expect(text(el)).toContain("Scanning normally");
    expect(text(el)).not.toMatch(/healthy/i);
  });

  it("renders the risk clause in the risk tone and the other clauses muted (#787)", () => {
    const el = AccountSummaryCard({
      account: ACCOUNT,
      health: health({
        summary: [
          { text: "9 agents", tone: "muted" as const },
          { text: "3 critical, 12 high findings", tone: "risk" as const },
        ],
      }),
      manageable: true,
      isAdmin: true,
    });
    expect(classOf(el, "3 critical, 12 high findings")).toContain("text-status-risk");
    expect(classOf(el, "9 agents")).not.toContain("text-status-risk");
  });

  it("renders an unreadable-findings clause in the attention tone (#535)", () => {
    const el = AccountSummaryCard({
      account: ACCOUNT,
      health: health({
        badge: "attention" as const,
        summary: [
          { text: "9 agents", tone: "muted" as const },
          { text: "findings unreadable for 1 agent", tone: "attention" as const },
        ],
      }),
      manageable: true,
      isAdmin: true,
    });
    expect(text(el)).toContain("Needs attention");
    expect(classOf(el, "findings unreadable for 1 agent")).toContain("text-status-attention");
  });

  it("renders the disconnected fallback, not a false all-clear, when health is undefined", () => {
    // health is undefined only when healthForActive dropped this account's row for an
    // undecryptable ExternalId ciphertext (lib/fleet/account-health.ts). We never looked, so the
    // copy must match disconnectedHealth()'s own string rather than claim zero agents were found.
    const el = AccountSummaryCard({
      account: ACCOUNT,
      health: undefined,
      manageable: true,
      isAdmin: true,
    });
    expect(text(el)).toContain("can't reach this account");
  });

  it("offers the footprint only to an admin", () => {
    const asAdmin = AccountSummaryCard({
      account: ACCOUNT,
      health: health(),
      manageable: true,
      isAdmin: true,
    });
    expect(hrefs(asAdmin)).toContain("/accounts/123456789012/footprint");
    // The footprint route is admin-gated with notFound(), so offering it to anyone else is a
    // link to a 404.
    const asEditor = AccountSummaryCard({
      account: ACCOUNT,
      health: health(),
      manageable: true,
      isAdmin: false,
    });
    expect(hrefs(asEditor)).not.toContain("/accounts/123456789012/footprint");
  });

  it("offers Manage only to someone who can manage", () => {
    const asEditor = AccountSummaryCard({
      account: ACCOUNT,
      health: health(),
      manageable: true,
      isAdmin: false,
    });
    expect(hrefs(asEditor)).toContain("/accounts/123456789012");
    const asViewer = AccountSummaryCard({
      account: ACCOUNT,
      health: health(),
      manageable: false,
      isAdmin: false,
    });
    expect(hrefs(asViewer)).not.toContain("/accounts/123456789012");
  });

  it("is not itself a link, so its entry points can be links", () => {
    // Nested interactive elements are invalid HTML and the inner links would not work. The proof
    // is that the account's own href appears exactly ONCE: as the Manage entry point, and not
    // also as a wrapper around the whole card.
    const el = AccountSummaryCard({
      account: ACCOUNT,
      health: health(),
      manageable: true,
      isAdmin: true,
    });
    const own = hrefs(el).filter((h) => h === "/accounts/123456789012");
    expect(own).toHaveLength(1);
    expect((el as ReactElement).type).toBe("div");
  });
});
