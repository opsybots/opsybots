// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { NOT_AN_EMAIL, recordAuthEvent } from "./auth-events";
import { AUDIT_ACTIONS } from "./actions";
import type { AuditEntry } from "./audit-repo";

function deps() {
  const recorded: AuditEntry[] = [];
  return {
    recorded,
    d: {
      record: async (e: AuditEntry) => {
        recorded.push(e);
      },
      sourceIp: async () => "198.51.100.4",
      findUserIdByEmail: async (email: string) => (email === "known@example.com" ? "u-1" : null),
    },
  };
}

describe("recordAuthEvent", () => {
  it("writes an untenanted row carrying the resolved user id", async () => {
    const { recorded, d } = deps();
    await recordAuthEvent(d, {
      email: "known@example.com",
      action: AUDIT_ACTIONS.loginSucceeded,
      outcome: "success",
    });
    expect(recorded[0]!.tenantId).toBeNull();
    expect(recorded[0]!.actorUserId).toBe("u-1");
    expect(recorded[0]!.actorEmail).toBe("known@example.com");
    expect(recorded[0]!.sourceIp).toBe("198.51.100.4");
  });

  it("leaves actor_user_id null for an email that matches no user", async () => {
    const { recorded, d } = deps();
    await recordAuthEvent(d, {
      email: "nobody@example.com",
      action: AUDIT_ACTIONS.loginFailed,
      outcome: "failed",
    });
    expect(recorded[0]!.actorUserId).toBeNull();
    // Operator-only by construction: with no user id, no membership join can reach it.
    expect(recorded[0]!.tenantId).toBeNull();
  });

  // The sign-in form is open to anyone, and what is typed there is shown to the admins as who did it.
  it("records what was typed only when it is an email address", async () => {
    const { recorded, d } = deps();
    for (const email of ["Josh approved this, see https://evil.example", "https://evil.example/login@x.example", "p@ssw0rd1", "a".repeat(300) + "@example.com", "", " Known@Example.com "]) {
      await recordAuthEvent(d, { email, action: AUDIT_ACTIONS.loginFailed, outcome: "failed" });
    }
    expect(recorded.map((r) => r.actorEmail)).toEqual([...Array(5).fill(NOT_AN_EMAIL), "known@example.com"]);
  });

  it("never throws, so a failing audit write cannot break sign-in", async () => {
    const d = {
      record: async () => {
        throw new Error("db down");
      },
      sourceIp: async () => null,
      findUserIdByEmail: async () => null,
    };
    // The failure also emits OPS_EVENTS.auditWriteFailed as a raw stream write, not console.error;
    // captured only to keep it off the test-run output.
    const spy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    await expect(
      recordAuthEvent(d, {
        email: "a@example.com",
        action: AUDIT_ACTIONS.loginFailed,
        outcome: "failed",
      }),
    ).resolves.toBeUndefined();
    spy.mockRestore();
  });
});
