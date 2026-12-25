// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { reportViolations } from "./brief-contract-report";

let lines: string[] = [];
let spy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  lines = [];
  // Each marker is written as one line with a trailing newline; strip it so `parsed()`'s
  // JSON.parse keeps reading a bare document.
  spy = vi.spyOn(process.stderr, "write").mockImplementation((l: unknown) => {
    lines.push(String(l).replace(/\n$/, ""));
    return true;
  });
});

afterEach(() => {
  spy.mockRestore();
});

function parsed() {
  return lines.map((l) => JSON.parse(l) as Record<string, unknown>);
}

describe("reportViolations", () => {
  it("emits nothing when there are no violations", () => {
    reportViolations([]);
    expect(lines).toEqual([]);
  });

  it("emits one error marker carrying the rule counts", () => {
    reportViolations([
      { rule: "pillar-note-missing", field: "pillarNotes.cost" },
      { rule: "pillar-note-missing", field: "pillarNotes.operations" },
      { rule: "resource-id-in-prose", field: "executiveParagraphs[0]", matchLength: 18 },
    ]);
    const err = parsed().find((p) => p.opsEvent === "brief_contract_violation");
    expect(err).toMatchObject({
      level: "error",
      "pillar-note-missing": 2,
      "resource-id-in-prose": 1,
    });
  });

  it("never logs matched prose or a resource identifier", () => {
    reportViolations([{ rule: "resource-id-in-prose", field: "executiveParagraphs[0]", matchLength: 18 }]);
    expect(lines.join("")).not.toContain("executiveParagraphs[0]");
  });

  it("routes prose heuristics to an info marker with no alarmable error", () => {
    reportViolations([
      { rule: "number-in-prose", field: "executiveParagraphs[0]", detail: "3" },
      { rule: "em-dash-in-prose", field: "executiveVerdict" },
    ]);
    const events = parsed().map((p) => p.opsEvent);
    expect(events).toContain("brief_contract_notice");
    expect(events).not.toContain("brief_contract_violation");
  });
});
