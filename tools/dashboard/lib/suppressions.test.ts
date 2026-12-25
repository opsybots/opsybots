// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  toRows,
  rowsToFile,
  upsertSuppression,
  removeSuppression,
  parseResourceIds,
  suppressionStatus,
  isDuplicateSuppression,
  isActiveSuppression,
  defaultAddedBy,
  type Row,
} from "./suppressions";
import type { Suppression, SuppressionFile } from "./schema/suppressions";

function sup(over: Partial<Suppression> & { finding_id: string }): Suppression {
  return {
    finding_id: over.finding_id,
    mode: over.mode ?? "ack",
    resource_ids: over.resource_ids ?? null,
    reason: over.reason ?? "r",
    added_by: over.added_by ?? "me",
    added_at: over.added_at ?? "2026-05-01",
    expires_at: over.expires_at ?? null,
  };
}
function row(over: Partial<Suppression> & { finding_id: string; _key: string }): Row {
  return { ...sup(over), _key: over._key };
}

describe("toRows / rowsToFile", () => {
  it("assigns unique keys and round-trips back to the entries", () => {
    const file: SuppressionFile = {
      version: 1,
      updated_at: null,
      suppressions: [sup({ finding_id: "a" }), sup({ finding_id: "b" })],
    };
    const rows = toRows(file);
    expect(rows).toHaveLength(2);
    expect(new Set(rows.map((r) => r._key)).size).toBe(2);
    const back = rowsToFile(file, rows);
    expect(back.suppressions).toEqual(file.suppressions);
    expect(back.version).toBe(1);
  });
});

describe("upsertSuppression", () => {
  it("appends with the given key when no row matches", () => {
    const rows = [row({ finding_id: "a", _key: "k1" })];
    const next = upsertSuppression(rows, sup({ finding_id: "b" }), "k2");
    expect(next.map((r) => r._key)).toEqual(["k1", "k2"]);
    expect(next[1]!.finding_id).toBe("b");
    expect(rows).toHaveLength(1); // input not mutated
  });
  it("replaces the matching row, keeping the key", () => {
    const rows = [row({ finding_id: "a", _key: "k1" }), row({ finding_id: "b", _key: "k2" })];
    const next = upsertSuppression(rows, sup({ finding_id: "a", reason: "updated" }), "k1");
    expect(next).toHaveLength(2);
    expect(next[0]!._key).toBe("k1");
    expect(next[0]!.reason).toBe("updated");
  });
});

describe("removeSuppression", () => {
  it("drops the row with the key", () => {
    const rows = [row({ finding_id: "a", _key: "k1" }), row({ finding_id: "b", _key: "k2" })];
    expect(removeSuppression(rows, "k1").map((r) => r.finding_id)).toEqual(["b"]);
  });
  it("is a no-op when the key is absent", () => {
    const rows = [row({ finding_id: "a", _key: "k1" })];
    expect(removeSuppression(rows, "missing").map((r) => r.finding_id)).toEqual(["a"]);
  });
});

describe("parseResourceIds", () => {
  it("splits on newlines/commas, trims, drops empties, dedupes", () => {
    expect(parseResourceIds("a\nb, c\n\n a ")).toEqual(["a", "b", "c"]);
  });
  it("returns [] for an empty string", () => {
    expect(parseResourceIds("")).toEqual([]);
  });
});

describe("suppressionStatus", () => {
  const today = "2026-05-31";
  it("never expires when expires_at is null", () => {
    expect(suppressionStatus(sup({ finding_id: "a", expires_at: null }), today)).toEqual({
      tone: "muted",
      label: "never expires",
    });
  });
  it("expired when the date is past", () => {
    expect(suppressionStatus(sup({ finding_id: "a", expires_at: "2026-05-01" }), today).tone).toBe("danger");
  });
  it("warns when expiring within 14 days", () => {
    expect(suppressionStatus(sup({ finding_id: "a", expires_at: "2026-06-07" }), today)).toEqual({
      tone: "warning",
      label: "expires in 7d",
    });
  });
  it("active when far in the future", () => {
    expect(suppressionStatus(sup({ finding_id: "a", expires_at: "2026-12-31" }), today).tone).toBe("success");
  });
  it("warns with 'expires in 0d' when today is the expiry date", () => {
    expect(suppressionStatus(sup({ finding_id: "a", expires_at: "2026-05-31" }), today)).toEqual({
      tone: "warning",
      label: "expires in 0d",
    });
  });
});

describe("isDuplicateSuppression", () => {
  it("matches same finding_id when both are whole-scope", () => {
    expect(isDuplicateSuppression([sup({ finding_id: "a" })], sup({ finding_id: "a" }))).toBe(true);
  });
  it("different finding_id is not a duplicate", () => {
    expect(isDuplicateSuppression([sup({ finding_id: "a" })], sup({ finding_id: "b" }))).toBe(false);
  });
  it("whole vs partial scope on the same finding_id are different", () => {
    expect(
      isDuplicateSuppression([sup({ finding_id: "a" })], sup({ finding_id: "a", resource_ids: ["x"] })),
    ).toBe(false);
  });
  it("same partial set matches regardless of order", () => {
    expect(
      isDuplicateSuppression(
        [sup({ finding_id: "a", resource_ids: ["x", "y"] })],
        sup({ finding_id: "a", resource_ids: ["y", "x"] }),
      ),
    ).toBe(true);
  });
  it("different partial sets are not duplicates", () => {
    expect(
      isDuplicateSuppression(
        [sup({ finding_id: "a", resource_ids: ["x"] })],
        sup({ finding_id: "a", resource_ids: ["z"] }),
      ),
    ).toBe(false);
  });
  it("no existing entries → never a duplicate", () => {
    expect(isDuplicateSuppression([], sup({ finding_id: "a" }))).toBe(false);
  });
  it("duplicate ids within a list don't create a false match", () => {
    expect(
      isDuplicateSuppression(
        [sup({ finding_id: "a", resource_ids: ["x", "x"] })],
        sup({ finding_id: "a", resource_ids: ["x", "y"] })),
    ).toBe(false);
  });
});

describe("isActiveSuppression", () => {
  it("no expiry → active", () => {
    expect(isActiveSuppression(sup({ finding_id: "a", expires_at: null }), "2026-05-31")).toBe(true);
  });
  it("future expiry → active", () => {
    expect(isActiveSuppression(sup({ finding_id: "a", expires_at: "2026-12-31" }), "2026-05-31")).toBe(true);
  });
  it("expiry today → active (boundary is inclusive)", () => {
    expect(isActiveSuppression(sup({ finding_id: "a", expires_at: "2026-05-31" }), "2026-05-31")).toBe(true);
  });
  it("past expiry → inactive", () => {
    expect(isActiveSuppression(sup({ finding_id: "a", expires_at: "2026-01-01" }), "2026-05-31")).toBe(false);
  });
});

describe("defaultAddedBy", () => {
  it("uses the arn's last segment", () => {
    expect(defaultAddedBy({ arn: "arn:aws:iam::123456789012:user/Jane", user_id: "AIDAX" })).toBe("Jane");
  });
  it("falls back to user_id when arn is missing", () => {
    expect(defaultAddedBy({ arn: undefined, user_id: "AIDA123" })).toBe("AIDA123");
  });
  it("empty string when neither is present", () => {
    expect(defaultAddedBy({ arn: undefined, user_id: undefined })).toBe("");
  });
  it("handles null arn/user_id", () => {
    expect(defaultAddedBy({ arn: null, user_id: null })).toBe("");
  });
});
