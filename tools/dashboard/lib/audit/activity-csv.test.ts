// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { activityToCsv } from "./activity-csv";
import { buildActivityView, type ActivityRow } from "./activity-view";
import { agentTarget } from "./agent-target";
import type { AuditEvent } from "./audit-repo";

function row(over: Partial<ActivityRow> = {}): ActivityRow {
  return {
    id: "e-1",
    createdAt: new Date("2026-08-29T10:00:00.000Z"),
    actorEmail: "a@example.com",
    action: "member.removed",
    outcome: "success",
    targetLabel: "b@example.com",
    summary: "a@example.com removed b@example.com",
    sourceIp: null,
    ...over,
  };
}

describe("activityToCsv", () => {
  it("writes a header and one line per row", () => {
    const lines = activityToCsv([row()]).split("\n");
    expect(lines[0]).toBe("timestamp,actor,action,outcome,target");
    expect(lines[1]).toBe("2026-08-29T10:00:00.000Z,a@example.com,member.removed,success,b@example.com");
  });

  it("emits only the header for an empty list", () => {
    expect(activityToCsv([])).toBe("timestamp,actor,action,outcome,target");
  });

  it("writes one line per row, in the order given", () => {
    const csv = activityToCsv([
      row({ id: "a", actorEmail: "a@example.com" }),
      row({ id: "b", actorEmail: "b@example.com" }),
    ]);
    expect(csv.split("\n")).toHaveLength(3);
  });

  it("quotes and escapes a field containing a comma or a quote", () => {
    const csv = activityToCsv([row({ targetLabel: 'a,b"c' })]);
    expect(csv).toContain('"a,b""c"');
  });

  it("neutralises a leading character a spreadsheet would treat as a formula", () => {
    const csv = activityToCsv([row({ targetLabel: "=1+1" })]);
    expect(csv).toContain("'=1+1");
  });

  it("neutralises every formula-lead character, not just '='", () => {
    for (const lead of ["+", "-", "@"]) {
      const csv = activityToCsv([row({ targetLabel: `${lead}cmd` })]);
      expect(csv).toContain(`'${lead}cmd`);
    }
  });

  // Regression for #482. This file kept its own narrower guard, /^[=+\-@]/, while findings-csv
  // guarded the full OWASP lead set. A tab-led payload escaped it, and tab is absent from the
  // quoting class too, so a cell with no quotes or commas was written to the file completely
  // unprotected. Excel strips the leading control character before deciding the cell is a
  // formula, so it evaluates. Not reachable through any current input path (every targetLabel
  // source is a validated email or a .trim()-ed name), which is exactly why nothing else covers
  // it: the safety is an implicit invariant, and this test is what makes it explicit.
  it("neutralises a leading control character, which no current input path can produce", () => {
    for (const lead of ["\t", "\r"]) {
      const csv = activityToCsv([row({ targetLabel: `${lead}=1+1` })]);
      expect(csv).toContain(`'${lead}'=1+1`);
    }
  });

  // Regression: the quoting regex used to be /[",\n]/, which quoted a bare LF but not a bare CR.
  // Excel and several CSV parsers treat a lone \r as a record terminator on its own, so an
  // unquoted one silently splits one logical row into two and the file stops being rectangular.
  it("quotes and escapes a field containing a bare carriage return, not just a bare newline", () => {
    const csv = activityToCsv([row({ targetLabel: "a\rb" })]);
    expect(csv).toContain('"a\rb"');
  });

  it("renders a null target as an empty cell, not the literal 'null'", () => {
    const csv = activityToCsv([row({ targetLabel: null })]);
    expect(csv.split("\n")[1]).toBe("2026-08-29T10:00:00.000Z,a@example.com,member.removed,success,");
  });

  it("never emits a source_ip column, even if a row somehow carries one", () => {
    const csv = activityToCsv([row({ sourceIp: "203.0.113.7" })]);
    expect(csv).not.toContain("203.0.113.7");
    expect(csv.split("\n")[0]!.split(",")).toHaveLength(5);
  });

  describe("truncation notice", () => {
    it("appends no notice when opts is omitted", () => {
      const csv = activityToCsv([row()]);
      const lines = csv.split("\n");
      expect(lines).toHaveLength(2); // header + one data row, nothing else
      expect(csv).not.toContain("NOTICE");
      expect(csv).not.toContain("truncated");
    });

    it("appends no notice when truncated is explicitly false", () => {
      const csv = activityToCsv([row()], { truncated: false });
      expect(csv.split("\n")).toHaveLength(2);
      expect(csv).not.toContain("NOTICE");
    });

    it("appends an unmistakable trailing notice row when truncated is true", () => {
      const csv = activityToCsv([row(), row({ id: "e-2" })], { truncated: true });
      const lines = csv.split("\n");
      // header + 2 data rows + 1 notice row
      expect(lines).toHaveLength(4);
      const notice = lines[3]!;
      expect(notice).toContain("truncated");
      expect(notice).toContain("2 rows"); // rows.length at the point of writing, not a hardcoded cap
      expect(notice.toLowerCase()).toContain("narrow the filters");
    });

    it("gives the notice row the SAME field count as the header, so a strict CSV consumer sees a rectangular file", () => {
      const csv = activityToCsv([row()], { truncated: true });
      const lines = csv.split("\n");
      const headerFields = lines[0]!.split(",").length;
      const noticeFields = lines[2]!.split(",").length;
      // A naive comma split is only safe here because the notice row is asserted comma-free by
      // startsWith below (its four leading fields are empty, and the current message text has no
      // commas of its own to be miscounted); a message with a comma would need a CSV-aware split.
      expect(lines[2]!.startsWith("NOTICE,,,,")).toBe(true);
      expect(noticeFields).toBe(headerFields);
    });

    it("uses a timestamp-column value that is not a valid ISO-8601 instant, so it cannot be mistaken for data", () => {
      const csv = activityToCsv([row()], { truncated: true });
      const noticeLine = csv.split("\n")[2]!;
      const marker = noticeLine.split(",")[0]!;
      expect(Number.isNaN(new Date(marker).getTime())).toBe(true);
    });

    // The route always passes MAX_ROWS (10,000, never 1), so "1 row" is unreachable in
    // production; the message text is still a pure function of its input and should read
    // correctly for every count it could ever be given, not just the one the route happens to use.
    it("uses correct singular/plural grammar regardless of how many rows are shown", () => {
      const oneRow = activityToCsv([row()], { truncated: true }).split("\n")[2]!;
      expect(oneRow).toContain("1 row.");
      expect(oneRow).not.toContain("1 rows");

      const twoRows = activityToCsv([row(), row({ id: "e-2" })], { truncated: true }).split("\n")[3]!;
      expect(twoRows).toContain("2 rows.");
    });
  });

  // Run now, a schedule change, pause and resume used to record the agent with no label, so the
  // export's target cell was empty for each. These go through buildActivityView as the export
  // route does, with the label from agentTarget, the helper the server actions record through.
  describe("agent rows", () => {
    function agentEvent(action: AuditEvent["action"], targetLabel: string | null): AuditEvent {
      return {
        id: "e-1",
        tenantId: "t-1",
        actorUserId: "u-1",
        actorEmail: "a@example.com",
        actorRole: "editor",
        action,
        outcome: "success",
        targetType: "agent",
        targetId: "cost-watchdog",
        targetLabel,
        detail: { accountId: "111122223333" },
        sourceIp: null,
        createdAt: new Date("2026-08-29T10:00:00.000Z"),
      };
    }

    it("names the agent and account in the target cell of every agent row", () => {
      const label = agentTarget("cost-watchdog", "Production").label ?? null;
      const view = buildActivityView(
        [
          agentEvent("agent.run_triggered", label),
          agentEvent("agent.cadence_changed", label),
          agentEvent("agent.paused", label),
          agentEvent("agent.resumed", label),
        ],
        { limit: 50, scope: "tenant" },
      );
      expect(activityToCsv(view.rows).split("\n").slice(1)).toEqual([
        "2026-08-29T10:00:00.000Z,a@example.com,agent.run_triggered,success,Cost Watchdog on Production",
        "2026-08-29T10:00:00.000Z,a@example.com,agent.cadence_changed,success,Cost Watchdog on Production",
        "2026-08-29T10:00:00.000Z,a@example.com,agent.paused,success,Cost Watchdog on Production",
        "2026-08-29T10:00:00.000Z,a@example.com,agent.resumed,success,Cost Watchdog on Production",
      ]);
    });

    // Stored rows are never rewritten, so one written before the label existed still has none.
    it("leaves the target cell of an older, unlabelled agent row empty", () => {
      const view = buildActivityView([agentEvent("agent.run_triggered", null)], {
        limit: 50,
        scope: "tenant",
      });
      expect(activityToCsv(view.rows).split("\n")[1]).toBe(
        "2026-08-29T10:00:00.000Z,a@example.com,agent.run_triggered,success,",
      );
    });
  });

  // Customer-edition spec 4.9: only an explicit opt-in writes the IP.
  describe("source_ip column", () => {
    it("adds a sixth source_ip column only when asked", () => {
      const lines = activityToCsv([row({ sourceIp: "203.0.113.7" })], { includeSourceIp: true }).split("\n");
      expect(lines[0]).toBe("timestamp,actor,action,outcome,target,source_ip");
      expect(lines[1]).toBe(
        "2026-08-29T10:00:00.000Z,a@example.com,member.removed,success,b@example.com,203.0.113.7",
      );
    });

    it("writes an empty cell for a row with no IP", () => {
      const lines = activityToCsv([row({ sourceIp: null })], { includeSourceIp: true }).split("\n");
      expect(lines[1]).toBe("2026-08-29T10:00:00.000Z,a@example.com,member.removed,success,b@example.com,");
    });

    it("keeps the truncation notice as wide as the six-column header", () => {
      const lines = activityToCsv([row()], { truncated: true, includeSourceIp: true }).split("\n");
      expect(lines[0]!.split(",")).toHaveLength(6);
      expect(lines[2]!.startsWith("NOTICE,,,,")).toBe(true);
      expect(lines[2]!.split(",")).toHaveLength(6);
    });
  });
});
