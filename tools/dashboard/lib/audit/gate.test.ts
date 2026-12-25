// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { NoAccessError } from "@/lib/auth/errors";
import { auditedGateWith, auditBestEffort } from "./gate";
import { AUDIT_ACTIONS } from "./actions";
import { OPS_EVENTS } from "@/lib/observability/ops-event";
import type { AuditEntry } from "./audit-repo";
import type { TenantContext } from "@/lib/tenancy/current-tenant";

function ctx(role: "viewer" | "editor" | "admin"): TenantContext {
  return {
    tenantId: "t-1",
    name: "Acme",
    userId: "u-1",
    email: "a@example.com",
    role,
    scope: { kind: "all" },
  };
}

function deps(role: "viewer" | "editor" | "admin") {
  const recorded: AuditEntry[] = [];
  return {
    recorded,
    d: {
      resolve: async () => ctx(role),
      record: async (e: AuditEntry) => {
        recorded.push(e);
      },
      sourceIp: async () => "203.0.113.9",
    },
  };
}

describe("auditedGateWith", () => {
  it("passes an admin through and records nothing", async () => {
    const { recorded, d } = deps("admin");
    const g = await auditedGateWith(d, "admin", AUDIT_ACTIONS.memberRemoved);
    expect(g.ok).toBe(true);
    expect(recorded).toHaveLength(0);
  });

  it("records one denied row when the role is too low", async () => {
    const { recorded, d } = deps("viewer");
    const g = await auditedGateWith(d, "admin", AUDIT_ACTIONS.memberRemoved, {
      type: "membership",
      id: "m-1",
      label: "b@example.com",
    });

    expect(g.ok).toBe(false);
    expect(recorded).toHaveLength(1);
    expect(recorded[0]!.outcome).toBe("denied");
    expect(recorded[0]!.action).toBe("member.removed");
    expect(recorded[0]!.actorRole).toBe("viewer");
    expect(recorded[0]!.actorEmail).toBe("a@example.com");
    expect(recorded[0]!.tenantId).toBe("t-1");
    expect(recorded[0]!.targetLabel).toBe("b@example.com");
    expect(recorded[0]!.sourceIp).toBe("203.0.113.9");
  });

  it("propagates NoAccessError rather than turning it into a denial", async () => {
    const d = {
      resolve: async () => {
        throw new NoAccessError("unauthenticated");
      },
      record: async () => {},
      sourceIp: async () => null,
    };
    await expect(auditedGateWith(d, "admin", AUDIT_ACTIONS.memberRemoved)).rejects.toBeInstanceOf(
      NoAccessError,
    );
  });

  it("does not let a failing audit write block the denial path", async () => {
    const d = {
      resolve: async () => ctx("viewer"),
      record: async () => {
        throw new Error("db down");
      },
      sourceIp: async () => null,
    };
    const g = await auditedGateWith(d, "admin", AUDIT_ACTIONS.memberRemoved);
    expect(g.ok).toBe(false);
  });
});

describe("auditBestEffort", () => {
  it("runs the write and resolves when it succeeds", async () => {
    let ran = false;
    await auditBestEffort(AUDIT_ACTIONS.accountRenamed, async () => {
      ran = true;
    });
    expect(ran).toBe(true);
  });

  it("swallows a failing write rather than throwing, so the caller's own effect is unaffected", async () => {
    // The marker is a raw stream write, not console.error; captured only to keep it off the
    // test-run output (the marker's own shape is asserted by the test below).
    const spy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    await expect(
      auditBestEffort(AUDIT_ACTIONS.accountRenamed, async () => {
        throw new Error("db down");
      }),
    ).resolves.toBeUndefined();
    spy.mockRestore();
  });

  it("emits OPS_EVENTS.auditWriteFailed, carrying the action and only the error NAME", async () => {
    const spy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    try {
      await auditBestEffort(AUDIT_ACTIONS.accountRenamed, async () => {
        throw new TypeError("insert failed: column too long");
      });
      expect(spy).toHaveBeenCalledTimes(1);
      // Strip the trailing newline the raw stream write adds, so JSON.parse keeps reading a
      // bare document.
      const line = JSON.parse(String(spy.mock.calls[0]![0]).replace(/\n$/, "")) as Record<
        string,
        unknown
      >;
      expect(line.opsEvent).toBe(OPS_EVENTS.auditWriteFailed);
      expect(line.action).toBe(AUDIT_ACTIONS.accountRenamed);
      expect(line.error).toBe("TypeError");
      // Never the message: it can carry a caller-supplied value (e.g. a db-driven detail).
      expect(JSON.stringify(line)).not.toContain("insert failed");
    } finally {
      spy.mockRestore();
    }
  });
});
