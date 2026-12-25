// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { readFileSync } from "node:fs";
import { isValidElement, type ReactElement, type ReactNode } from "react";

// The same two boundary stubs as slim-finding-row.test.ts: the row's imports reach server-only
// modules and the tenancy database.
vi.mock("@/app/(app)/findings/actions", () => ({ getFindingDetail: vi.fn() }));
vi.mock("@/app/(app)/agents/[agent_id]/suppressions/actions", () => ({ addSuppression: vi.fn() }));

const { FindingsList } = await import("@/components/findings-list");
const { SlimFindingRow } = await import("@/components/findings/slim-finding-row");
import { applyFilters } from "@/lib/all-findings";
import type { SlimFinding } from "@/lib/findings-slice";

const F: SlimFinding = {
  finding_id: "cw-ebs-unattached-us-east-1",
  runId: "run-a",
  agentId: "cost-watchdog",
  agentName: "Cost watchdog",
  region: "us-east-1",
  severity: "medium",
  title: "1 unattached volume",
  resource: { type: "aws:ec2:volume", ids: ["vol-1"], total_count: 1 },
  recommendation: { action_type: "manual_review", estimated_impact_usd_monthly: null },
  metadata: null,
};

// FindingsList uses no hooks, so it is called as a plain function and its tree walked.
type RowElement = ReactElement<{ f: SlimFinding; singleRun?: boolean }>;
function rowsIn(node: ReactNode): RowElement[] {
  if (Array.isArray(node)) return node.flatMap(rowsIn);
  if (!isValidElement<{ children?: ReactNode }>(node)) return [];
  if (node.type === SlimFindingRow) return [node as unknown as RowElement];
  return rowsIn(node.props.children);
}

const keyOf = (f: SlimFinding) => {
  const rows = rowsIn(FindingsList({ findings: [f] }));
  expect(rows).toHaveLength(1);
  return rows[0]!.key;
};

// A row keeps the detail it fetched for as long as its key stays the same.
describe("FindingsList row keys", () => {
  it("gives the same finding ID from a different run a new row", () => {
    expect(keyOf({ ...F, runId: "run-b" })).not.toBe(keyOf(F));
  });

  it("keeps the row when only the finding's suppression changes", () => {
    const suppressed = { ...F, metadata: { suppressed: true, suppression_pending: true } };
    expect(keyOf(suppressed)).toBe(keyOf(F));
  });
});

// An opened row fetches its detail again when it is handed a new object, so that must mean "the
// server sent the list again" and never "someone changed a filter".
describe("FindingsList rows", () => {
  it("hands each row the object it was given, whatever the filters", () => {
    const other = { ...F, finding_id: "cw-eip-unassociated", severity: "low" as const, region: "us-west-2" };
    for (const filters of [
      { showSuppressed: false },
      { showSuppressed: true, region: "us-east-1" },
      { showSuppressed: true, agent: "cost-watchdog", severity: "medium" as const },
    ]) {
      const row = rowsIn(FindingsList({ findings: applyFilters([other, F], filters) })).find(
        (r) => r.props.f.finding_id === F.finding_id,
      );
      expect(row?.props.f).toBe(F);
    }
  });
});

// The flag is optional, so typecheck cannot see it go missing.
describe("a single run's list", () => {
  it("tells each row it is one", () => {
    expect(rowsIn(FindingsList({ findings: [F], singleRun: true }))[0]!.props.singleRun).toBe(true);
  });

  it("is what the run page asks for", () => {
    const src = readFileSync(
      new URL("../app/(app)/agents/[agent_id]/runs/[run_id]/page.tsx", import.meta.url),
      "utf8",
    );
    expect(src).toMatch(/<FindingsList\b[^>]*\bsingleRun\b/);
  });
});
