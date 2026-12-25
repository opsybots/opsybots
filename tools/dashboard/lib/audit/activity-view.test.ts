// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { buildActivityView, categoryOf, encodeCursor, decodeCursor } from "./activity-view";
import { agentTarget } from "./agent-target";
import type { AuditEvent } from "./audit-repo";

function ev(over: Partial<AuditEvent> = {}): AuditEvent {
  return {
    id: "e-1",
    tenantId: "t-1",
    actorUserId: "u-1",
    actorEmail: "a@example.com",
    actorRole: "admin",
    action: "member.removed",
    outcome: "success",
    targetType: "membership",
    targetId: "m-1",
    targetLabel: "b@example.com",
    detail: {},
    sourceIp: "203.0.113.7",
    createdAt: new Date("2026-08-29T10:00:00.000Z"),
    ...over,
  };
}

describe("buildActivityView", () => {
  it("strips source_ip in the tenant view", () => {
    const v = buildActivityView([ev()], { limit: 50, scope: "tenant" });
    expect(v.rows[0]!.sourceIp).toBeNull();
  });

  it("keeps source_ip in the operator view", () => {
    const v = buildActivityView([ev()], { limit: 50, scope: "operator" });
    expect(v.rows[0]!.sourceIp).toBe("203.0.113.7");
  });

  // Filtering is NOT this function's job (it happens in the repo's SQL predicate, before the
  // database applies LIMIT), so buildActivityView must render every row it is handed, unfiltered.
  // See lib/audit/audit-repo.ts's listForTenantWithAuth for the filtering tests.
  it("renders every row it is given, performing no filtering of its own", () => {
    const rows = [
      ev({ id: "a", outcome: "success", action: "member.removed" }),
      ev({ id: "b", outcome: "denied", action: "agent.paused" }),
    ];
    const v = buildActivityView(rows, { limit: 50, scope: "tenant" });
    expect(v.rows.map((r) => r.id)).toEqual(["a", "b"]);
  });

  it("returns a cursor only when the page is full", () => {
    const rows = [ev({ id: "a" }), ev({ id: "b", createdAt: new Date("2026-08-29T09:00:00.000Z") })];
    expect(buildActivityView(rows, { limit: 2, scope: "tenant" }).nextCursor).toBe(
      "2026-08-29T09:00:00.000Z_b",
    );
    expect(buildActivityView(rows, { limit: 50, scope: "tenant" }).nextCursor).toBeNull();
  });

  it("renders a human summary for each row", () => {
    const v = buildActivityView([ev()], { limit: 50, scope: "tenant" });
    expect(v.rows[0]!.summary).toBe("a@example.com removed b@example.com");
  });

  it("says so when an action was denied", () => {
    const v = buildActivityView([ev({ outcome: "denied" })], { limit: 50, scope: "tenant" });
    expect(v.rows[0]!.summary).toContain("was denied");
  });

  // Nothing records license.installed from v2.0.0, but an install's stored rows keep it. Its gate call
  // and its refusal row carry no target (no license had been verified yet), so its verb must read whole without one rather than dangling "for".
  it("reads a license.installed row whole, with or without a target", () => {
    const installed = buildActivityView(
      [ev({ action: "license.installed", actorEmail: "admin@acme.com", targetLabel: "Acme, Inc." })],
      { limit: 50, scope: "tenant" },
    );
    expect(installed.rows[0]!.summary).toBe("admin@acme.com installed a license for Acme, Inc.");

    const denied = buildActivityView(
      [
        ev({
          action: "license.installed",
          actorEmail: "viewer@acme.com",
          targetLabel: null,
          outcome: "denied",
        }),
      ],
      { limit: 50, scope: "tenant" },
    );
    expect(denied.rows[0]!.summary).toBe("viewer@acme.com installed a license (was denied)");

    const failed = buildActivityView(
      [
        ev({
          action: "license.installed",
          actorEmail: "admin@acme.com",
          targetLabel: null,
          outcome: "failed",
        }),
      ],
      { limit: 50, scope: "tenant" },
    );
    expect(failed.rows[0]!.summary).toBe("admin@acme.com installed a license (did not complete)");
  });

  // Run now, a schedule change, pause and resume used to record the agent with no label, so the
  // row read "a@example.com ran" with nothing after the verb. The label comes from agentTarget,
  // the same helper the server actions record through.
  it("names the agent and account on every agent row", () => {
    const target = agentTarget("cost-watchdog", "Production");
    const agentEv = (id: string, action: AuditEvent["action"]) =>
      ev({ id, action, targetType: "agent", targetId: target.id, targetLabel: target.label });
    const v = buildActivityView(
      [
        agentEv("a", "agent.run_triggered"),
        agentEv("b", "agent.cadence_changed"),
        agentEv("c", "agent.paused"),
        agentEv("d", "agent.resumed"),
      ],
      { limit: 50, scope: "tenant" },
    );
    expect(v.rows.map((r) => r.summary)).toEqual([
      "a@example.com ran Cost Watchdog on Production",
      "a@example.com changed the schedule for Cost Watchdog on Production",
      "a@example.com paused Cost Watchdog on Production",
      "a@example.com resumed Cost Watchdog on Production",
    ]);
    expect(new Set(v.rows.map((r) => r.targetLabel))).toEqual(new Set(["Cost Watchdog on Production"]));
  });

  // The gate records a denial before the account is read, so that row names the agent alone.
  it("names the agent on a denied Run now", () => {
    const target = agentTarget("cost-watchdog");
    const v = buildActivityView(
      [
        ev({
          action: "agent.run_triggered",
          actorEmail: "viewer@acme.com",
          outcome: "denied",
          targetType: "agent",
          targetId: target.id,
          targetLabel: target.label,
        }),
      ],
      { limit: 50, scope: "tenant" },
    );
    expect(v.rows[0]!.summary).toBe("viewer@acme.com ran Cost Watchdog (was denied)");
  });

  // Rows written before the label existed are never rewritten (the table is append-only), so they
  // keep no label and read whole through a fallback verb instead of dangling after "ran".
  it("reads an unlabelled agent row whole", () => {
    const oldEv = (id: string, action: AuditEvent["action"], outcome: AuditEvent["outcome"] = "success") =>
      ev({ id, action, outcome, targetType: "agent", targetId: "cost-watchdog", targetLabel: null });
    const v = buildActivityView(
      [
        oldEv("a", "agent.run_triggered"),
        oldEv("b", "agent.cadence_changed"),
        oldEv("c", "agent.paused"),
        oldEv("d", "agent.resumed"),
        oldEv("e", "agent.run_triggered", "denied"),
        oldEv("f", "agent.paused", "failed"),
      ],
      { limit: 50, scope: "tenant" },
    );
    expect(v.rows.map((r) => r.summary)).toEqual([
      "a@example.com ran an agent",
      "a@example.com changed the schedule of an agent",
      "a@example.com paused an agent",
      "a@example.com resumed an agent",
      "a@example.com ran an agent (was denied)",
      "a@example.com paused an agent (did not complete)",
    ]);
    expect(v.rows.map((r) => r.targetLabel)).toEqual([null, null, null, null, null, null]);
  });

  it("names who had their password reset, and reads whole for a refusal, which carries no name", () => {
    const reset = (id: string, outcome: AuditEvent["outcome"], targetLabel: string | null) =>
      ev({ id, action: "member.password_reset", outcome, targetType: "membership", targetId: "m-2", targetLabel });
    const v = buildActivityView([reset("a", "success", "bob@example.com"), reset("b", "denied", null)], {
      limit: 50,
      scope: "tenant",
    });
    expect(v.rows.map((r) => r.summary)).toEqual([
      "a@example.com reset the password of bob@example.com",
      "a@example.com reset a member's password (was denied)",
    ]);
  });
});

describe("categoryOf", () => {
  // The single source of the category rule: the repo's SQL filter is built from the same
  // POSTURE_PREFIXES array this reads, so the two classifications cannot drift apart.
  it("classifies posture-prefixed actions as posture, everything else as access", () => {
    expect(categoryOf("agent.paused")).toBe("posture");
    expect(categoryOf("account.renamed")).toBe("posture");
    expect(categoryOf("suppression.added")).toBe("posture");
    expect(categoryOf("report.regenerate_requested")).toBe("posture");
    expect(categoryOf("member.removed")).toBe("access");
    expect(categoryOf("auth.login_failed")).toBe("access");
  });
});

describe("cursor encode/decode", () => {
  it("round-trips a well-formed cursor", () => {
    const c = { createdAt: new Date("2026-08-29T10:00:00.000Z"), id: "550e8400-e29b-41d4-a716-446655440000" };
    expect(decodeCursor(encodeCursor(c))).toEqual(c);
  });

  // The exact case fix #3 exists for: a hand-edited or truncated `before` query param must not
  // reach `new Date(...)` / a uuid column comparison and throw. decodeCursor is where that guard
  // lives, precisely so it is unit-testable independent of the RSC page.
  it("rejects a malformed cursor rather than producing an invalid Date or a non-uuid id", () => {
    expect(decodeCursor("")).toBeNull();
    expect(decodeCursor("not-a-cursor-at-all")).toBeNull();
    expect(decodeCursor("garbage-timestamp_550e8400-e29b-41d4-a716-446655440000")).toBeNull();
    expect(decodeCursor("2026-08-29T10:00:00.000Z_not-a-uuid")).toBeNull();
    expect(decodeCursor("2026-08-29T10:00:00.000Z_")).toBeNull();
  });
});

describe("agent reads", () => {
  const read = (over: Partial<AuditEvent> = {}) =>
    ev({
      actorEmail: "alice@example.com",
      action: "agent_app.read_findings",
      targetType: "connected_account",
      targetId: "111122223333",
      targetLabel: "prod",
      detail: { app: "AWS Ops Agent", clientId: "ops1" },
      ...over,
    });

  it("names the app the person used", () => {
    const v = buildActivityView([read()], { limit: 50, scope: "tenant" });
    expect(v.rows[0]!.summary).toBe("alice@example.com used AWS Ops Agent to read findings for prod");
  });

  it("falls back to an AI agent when the detail names no app", () => {
    for (const detail of [{}, { app: 7 }, { app: null }]) {
      const v = buildActivityView([read({ detail })], { limit: 50, scope: "tenant" });
      expect(v.rows[0]!.summary).toBe("alice@example.com used an AI agent to read findings for prod");
    }
  });

  it("is an access event", () => {
    expect(categoryOf("agent_app.read_findings")).toBe("access");
  });
});
