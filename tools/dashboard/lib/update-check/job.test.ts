// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it, vi } from "vitest";
import type { StoredAccountVersion } from "@/lib/updates/account-versions";
import { OPS_EVENTS } from "@/lib/observability/ops-event";
import {
  UPDATE_CHECK_EVERY_MS,
  UPDATE_CHECK_LEASE_KEY,
  UPDATE_CHECK_OFF_LEASE_KEY,
  UPDATE_CHECK_RETRY_MS,
  CHECK_NOW_LEASE_KEY,
  CHECK_NOW_MIN_INTERVAL_MS,
  nextUpdateCheckTtl,
} from "./cadence";
import type { UpdateCheckOutcome } from "./client";
import { checkAndReadAccounts, updateCheckJob, type UpdateCheckJobDeps } from "./job";

const NOW = new Date("2026-10-19T12:00:00.000Z");
const VERSION = "v0.43.0";
const AWS_ACCOUNT = "123456789012";

const GOOD: UpdateCheckOutcome = { index: "ok", error: null };
const FAILED: UpdateCheckOutcome = { index: "failed", error: "index:http-503" };

const ENTRIES: StoredAccountVersion[] = [
  { connectedAccountId: AWS_ACCOUNT, awsAccountId: AWS_ACCOUNT, lowest: "v0.43.0", readAt: NOW.toISOString() },
  { connectedAccountId: "210987654321", awsAccountId: "210987654321", lowest: "none", readAt: NOW.toISOString() },
];

interface Harness {
  deps: UpdateCheckJobDeps;
  calls: string[];
  fns: {
    leaseActive: ReturnType<typeof vi.fn>;
    startLease: ReturnType<typeof vi.fn>;
    run: ReturnType<typeof vi.fn>;
    readAccounts: ReturnType<typeof vi.fn>;
    accountsReadBy: ReturnType<typeof vi.fn>;
    storedAccountIds: ReturnType<typeof vi.fn>;
    connectedAccountIds: ReturnType<typeof vi.fn>;
    writeAccounts: ReturnType<typeof vi.fn>;
    info: ReturnType<typeof vi.fn>;
  };
}

/** The job's dependencies as spies, with `calls` recording the order the effects happen in. */
function harness(
  opts: {
    marker?: boolean;
    /** CheckForUpdates; defaults to on. */
    checksOn?: boolean;
    readBy?: string | null;
    outcome?: UpdateCheckOutcome;
    /** The AWS account ids in the stored list; defaults to ENTRIES'. */
    stored?: string[] | null;
    /** The AWS account ids connected now; defaults to ENTRIES'. */
    connected?: string[];
  } = {},
): Harness {
  const calls: string[] = [];
  const fns = {
    leaseActive: vi.fn(async (key: string) => {
      calls.push(`leaseActive:${key}`);
      return opts.marker ?? false;
    }),
    startLease: vi.fn(async (key: string, ttlMs: number) => {
      calls.push(`startLease:${key}:${ttlMs}`);
    }),
    run: vi.fn(async () => {
      calls.push("run");
      return opts.outcome ?? GOOD;
    }),
    readAccounts: vi.fn(async () => {
      calls.push("readAccounts");
      return ENTRIES;
    }),
    accountsReadBy: vi.fn(async () => {
      calls.push("accountsReadBy");
      return opts.readBy === undefined ? VERSION : opts.readBy;
    }),
    storedAccountIds: vi.fn(async () => {
      calls.push("storedAccountIds");
      return opts.stored === undefined ? ENTRIES.map((e) => e.awsAccountId) : opts.stored;
    }),
    connectedAccountIds: vi.fn(async () => {
      calls.push("connectedAccountIds");
      return opts.connected ?? ENTRIES.map((e) => e.awsAccountId);
    }),
    writeAccounts: vi.fn(async () => {
      calls.push("writeAccounts");
    }),
    info: vi.fn(),
  };
  const deps: UpdateCheckJobDeps = {
    now: () => NOW,
    version: VERSION,
    checksOn: opts.checksOn ?? true,
    leaseActive: fns.leaseActive,
    startLease: fns.startLease,
    run: fns.run,
    readAccounts: fns.readAccounts,
    accountsReadBy: fns.accountsReadBy,
    storedAccountIds: fns.storedAccountIds,
    connectedAccountIds: fns.connectedAccountIds,
    writeAccounts: fns.writeAccounts,
    log: { info: fns.info },
  };
  return { deps, calls, fns };
}

describe("the update check cadence (spec 4.3)", () => {
  it("pins the cadence constants and the three marker names", () => {
    expect(UPDATE_CHECK_EVERY_MS).toBe(24 * 60 * 60 * 1000);
    expect(UPDATE_CHECK_RETRY_MS).toBe(60 * 60 * 1000);
    expect(CHECK_NOW_MIN_INTERVAL_MS).toBe(60 * 1000);
    expect(UPDATE_CHECK_LEASE_KEY).toBe("update-check:next");
    expect(UPDATE_CHECK_OFF_LEASE_KEY).toBe("update-check:off");
    expect(CHECK_NOW_LEASE_KEY).toBe("update-check:now");
  });

  describe("nextUpdateCheckTtl", () => {
    it("waits a day after a clean run", () => {
      expect(nextUpdateCheckTtl(GOOD)).toBe(UPDATE_CHECK_EVERY_MS);
    });

    it("waits an hour after a failed index read", () => {
      expect(nextUpdateCheckTtl(FAILED)).toBe(UPDATE_CHECK_RETRY_MS);
    });

    it("does not count an index that arrived but was not accepted as a failure", () => {
      // The read worked; retrying in an hour would read the same file again.
      expect(nextUpdateCheckTtl({ index: "invalid", error: "index:invalid" })).toBe(UPDATE_CHECK_EVERY_MS);
    });
  });
});

describe("updateCheckJob with checks off (the open-source v2.0.0 design, section 4)", () => {
  it("never runs the check, reads the accounts, and waits a day under the off marker", async () => {
    const h = harness({ checksOn: false });
    expect(await updateCheckJob(h.deps)).toEqual({ skipped: false, detail: { index: "off", error: null, accountsRead: 2 } });
    expect(h.fns.run).not.toHaveBeenCalled();
    expect(h.calls).toEqual([
      `leaseActive:${UPDATE_CHECK_OFF_LEASE_KEY}`,
      "readAccounts",
      "writeAccounts",
      `startLease:${UPDATE_CHECK_OFF_LEASE_KEY}:${UPDATE_CHECK_EVERY_MS}`,
    ]);
    expect(h.fns.info).toHaveBeenCalledExactlyOnceWith(OPS_EVENTS.updateCheckOk, { index: "off", error: null, accountsRead: 2 });
  });

  it("still reads the accounts again when one is connected while the marker is active", async () => {
    const h = harness({ checksOn: false, marker: true, connected: [AWS_ACCOUNT, "210987654321", "333333333333"] });
    expect(await updateCheckJob(h.deps)).toEqual({ skipped: false, detail: { accountsRead: 2 } });
    expect(h.fns.run).not.toHaveBeenCalled();
  });
});

describe("updateCheckJob (spec 4.3)", () => {
  it("does nothing when the marker is active and this version wrote the list of the accounts connected now", async () => {
    const h = harness({ marker: true, readBy: VERSION });
    expect(await updateCheckJob(h.deps)).toEqual({ skipped: true });
    expect(h.calls).toEqual([
      `leaseActive:${UPDATE_CHECK_LEASE_KEY}`,
      "accountsReadBy",
      "storedAccountIds",
      "connectedAccountIds",
    ]);
    expect(h.fns.info).not.toHaveBeenCalled();
  });

  it("does nothing when the same accounts are connected, listed in another order", async () => {
    const h = harness({ marker: true, readBy: VERSION, connected: ["210987654321", AWS_ACCOUNT] });
    expect(await updateCheckJob(h.deps)).toEqual({ skipped: true });
    expect(h.fns.readAccounts).not.toHaveBeenCalled();
  });

  describe("when the connected accounts changed since the last read (spec 4.4)", () => {
    it("refreshes only the accounts when an account was added", async () => {
      const h = harness({ marker: true, readBy: VERSION, connected: [AWS_ACCOUNT, "210987654321", "333333333333"] });
      expect(await updateCheckJob(h.deps)).toEqual({ skipped: false, detail: { accountsRead: 2 } });
      expect(h.fns.run).not.toHaveBeenCalled();
      expect(h.fns.startLease).not.toHaveBeenCalled();
      expect(h.fns.writeAccounts).toHaveBeenCalledExactlyOnceWith(ENTRIES, VERSION, NOW);
    });

    it("refreshes only the accounts when an account was removed", async () => {
      const h = harness({ marker: true, readBy: VERSION, connected: [AWS_ACCOUNT] });
      expect(await updateCheckJob(h.deps)).toEqual({ skipped: false, detail: { accountsRead: 2 } });
      expect(h.fns.run).not.toHaveBeenCalled();
      expect(h.fns.startLease).not.toHaveBeenCalled();
      expect(h.fns.writeAccounts).toHaveBeenCalledOnce();
    });

    it("refreshes only the accounts when one account replaced another", async () => {
      const h = harness({ marker: true, readBy: VERSION, connected: [AWS_ACCOUNT, "333333333333"] });
      expect(await updateCheckJob(h.deps)).toEqual({ skipped: false, detail: { accountsRead: 2 } });
      expect(h.fns.run).not.toHaveBeenCalled();
    });

    it("refreshes only the accounts when the stored list cannot be read", async () => {
      const h = harness({ marker: true, readBy: VERSION, stored: null });
      expect(await updateCheckJob(h.deps)).toEqual({ skipped: false, detail: { accountsRead: 2 } });
      expect(h.fns.run).not.toHaveBeenCalled();
    });

    it("does not list the connected accounts when an older version wrote the list, which refreshes anyway", async () => {
      const h = harness({ marker: true, readBy: "v0.42.0" });
      await updateCheckJob(h.deps);
      expect(h.fns.connectedAccountIds).not.toHaveBeenCalled();
      expect(h.fns.writeAccounts).toHaveBeenCalledOnce();
    });
  });

  it("refreshes only the accounts when the marker is active and another version wrote the list", async () => {
    const h = harness({ marker: true, readBy: "v0.42.0" });
    const result = await updateCheckJob(h.deps);
    expect(result).toEqual({ skipped: false, detail: { accountsRead: 2 } });
    expect(h.fns.run).not.toHaveBeenCalled();
    expect(h.fns.startLease).not.toHaveBeenCalled();
    expect(h.fns.writeAccounts).toHaveBeenCalledExactlyOnceWith(ENTRIES, VERSION, NOW);
  });

  it("refreshes the accounts when the marker is active and no version has written a list yet", async () => {
    const h = harness({ marker: true, readBy: null });
    const result = await updateCheckJob(h.deps);
    expect(result).toEqual({ skipped: false, detail: { accountsRead: 2 } });
    expect(h.fns.run).not.toHaveBeenCalled();
    expect(h.fns.writeAccounts).toHaveBeenCalledExactlyOnceWith(ENTRIES, VERSION, NOW);
  });

  it("runs the check, then the accounts, then sets a day-long marker", async () => {
    const h = harness();
    const result = await updateCheckJob(h.deps);
    expect(h.calls).toEqual([
      `leaseActive:${UPDATE_CHECK_LEASE_KEY}`,
      "run",
      "readAccounts",
      "writeAccounts",
      `startLease:${UPDATE_CHECK_LEASE_KEY}:${UPDATE_CHECK_EVERY_MS}`,
    ]);
    expect(h.fns.writeAccounts).toHaveBeenCalledExactlyOnceWith(ENTRIES, VERSION, NOW);
    expect(result).toEqual({ skipped: false, detail: { index: "ok", error: null, accountsRead: 2 } });
  });

  it("sets an hour-long marker after a failed index read, and still refreshes the accounts", async () => {
    const h = harness({ outcome: FAILED });
    const result = await updateCheckJob(h.deps);
    expect(h.fns.writeAccounts).toHaveBeenCalledExactlyOnceWith(ENTRIES, VERSION, NOW);
    expect(h.fns.startLease).toHaveBeenCalledExactlyOnceWith(UPDATE_CHECK_LEASE_KEY, UPDATE_CHECK_RETRY_MS);
    expect(result).toEqual({ skipped: false, detail: { index: "failed", error: "index:http-503", accountsRead: 2 } });
  });

  describe("when the account refresh fails", () => {
    // The check and the account read are independent. The marker follows the check's own outcome, so
    // a fault in the account list never makes the next pass download the index early.
    const refreshFailure = Object.assign(new Error("the account list could not be read"), {
      name: "AccountListFailure",
    });

    it("sets the marker from the check's outcome, then rejects with the refresh's own error", async () => {
      const h = harness();
      h.fns.readAccounts.mockRejectedValueOnce(refreshFailure);
      await expect(updateCheckJob(h.deps)).rejects.toBe(refreshFailure);
      // The rejecting readAccounts replaces the harness's recording one, so it is not in `calls`.
      expect(h.calls).toEqual([
        `leaseActive:${UPDATE_CHECK_LEASE_KEY}`,
        "run",
        `startLease:${UPDATE_CHECK_LEASE_KEY}:${UPDATE_CHECK_EVERY_MS}`,
      ]);
      expect(h.fns.writeAccounts).not.toHaveBeenCalled();
    });

    it("sets the marker the same way when storing the accounts is what threw", async () => {
      const h = harness();
      h.fns.writeAccounts.mockRejectedValueOnce(refreshFailure);
      await expect(updateCheckJob(h.deps)).rejects.toBe(refreshFailure);
      expect(h.fns.startLease).toHaveBeenCalledExactlyOnceWith(UPDATE_CHECK_LEASE_KEY, UPDATE_CHECK_EVERY_MS);
    });

    it("sets the hour-long marker when the index read failed too", async () => {
      const h = harness({ outcome: FAILED });
      h.fns.readAccounts.mockRejectedValueOnce(refreshFailure);
      await expect(updateCheckJob(h.deps)).rejects.toBe(refreshFailure);
      expect(h.fns.startLease).toHaveBeenCalledExactlyOnceWith(UPDATE_CHECK_LEASE_KEY, UPDATE_CHECK_RETRY_MS);
    });

    it("still reports the check's own outcome, with no accounts count", async () => {
      const h = harness();
      h.fns.readAccounts.mockRejectedValueOnce(refreshFailure);
      await expect(updateCheckJob(h.deps)).rejects.toBe(refreshFailure);
      expect(h.fns.info).toHaveBeenCalledExactlyOnceWith(OPS_EVENTS.updateCheckOk, {
        index: "ok",
        error: null,
        accountsRead: null,
      });
    });

    it("leaves the next pass to read the accounts only, without downloading the index again", async () => {
      // A stateful fake: startLease really starts the marker and writeAccounts really records
      // the version, so the second pass sees what the first one left behind.
      let marker = false;
      let readBy: string | null = null;
      const h = harness();
      h.fns.leaseActive.mockImplementation(async () => marker);
      h.fns.startLease.mockImplementation(async () => {
        marker = true;
      });
      h.fns.accountsReadBy.mockImplementation(async () => readBy);
      h.fns.writeAccounts.mockImplementation(async (_entries: unknown, by: string) => {
        readBy = by;
      });

      h.fns.readAccounts.mockRejectedValueOnce(refreshFailure);
      await expect(updateCheckJob(h.deps)).rejects.toBe(refreshFailure);
      expect(h.fns.run).toHaveBeenCalledOnce();

      expect(await updateCheckJob(h.deps)).toEqual({ skipped: false, detail: { accountsRead: 2 } });
      expect(h.fns.run).toHaveBeenCalledOnce();
      expect(h.fns.writeAccounts).toHaveBeenCalledExactlyOnceWith(ENTRIES, VERSION, NOW);

      expect(await updateCheckJob(h.deps)).toEqual({ skipped: true });
      expect(h.fns.run).toHaveBeenCalledOnce();
    });

    it("still rejects, and sets no marker, when the accounts-only refresh fails on a later pass", async () => {
      const h = harness({ marker: true, readBy: "v0.42.0" });
      h.fns.readAccounts.mockRejectedValueOnce(refreshFailure);
      await expect(updateCheckJob(h.deps)).rejects.toBe(refreshFailure);
      expect(h.fns.run).not.toHaveBeenCalled();
      expect(h.fns.startLease).not.toHaveBeenCalled();
    });
  });

  it("sets no marker when the check itself throws, which its contract rules out", async () => {
    const h = harness();
    h.fns.run.mockRejectedValueOnce(new Error("a defect"));
    await expect(updateCheckJob(h.deps)).rejects.toThrow("a defect");
    expect(h.fns.startLease).not.toHaveBeenCalled();
  });

  describe("markers", () => {
    it("emits update_check_ok with the outcome fields and the accounts count after a clean run", async () => {
      const h = harness();
      await updateCheckJob(h.deps);
      expect(h.fns.info).toHaveBeenCalledExactlyOnceWith(OPS_EVENTS.updateCheckOk, {
        index: "ok",
        error: null,
        accountsRead: 2,
      });
    });

    it("emits update_check_failed with the step and error name after a failed run", async () => {
      const h = harness({ outcome: FAILED });
      await updateCheckJob(h.deps);
      expect(h.fns.info).toHaveBeenCalledExactlyOnceWith(OPS_EVENTS.updateCheckFailed, {
        index: "failed",
        error: "index:http-503",
        accountsRead: 2,
      });
    });

    it("emits update_check_failed for an index that arrived but was rejected, so it is not reported clean", async () => {
      const h = harness({ outcome: { index: "invalid", error: "index:invalid" } });
      await updateCheckJob(h.deps);
      expect(h.fns.info).toHaveBeenCalledExactlyOnceWith(
        OPS_EVENTS.updateCheckFailed,
        expect.objectContaining({ index: "invalid", error: "index:invalid" }),
      );
    });

    it("never carries an account id, in either marker or in the returned detail", async () => {
      for (const o of [GOOD, FAILED]) {
        const h = harness({ outcome: o });
        const result = await updateCheckJob(h.deps);
        const written = JSON.stringify([h.fns.info.mock.calls, result]);
        expect(written).not.toContain(AWS_ACCOUNT);
        expect(written).not.toContain("210987654321");
      }
    });

    it("emits no marker when the job stands down", async () => {
      const h = harness({ marker: true, readBy: VERSION });
      await updateCheckJob(h.deps);
      expect(h.fns.info).not.toHaveBeenCalled();
    });
  });
});

describe("checkAndReadAccounts (Check now)", () => {
  it("runs the check and the account refresh once, never reading or setting the marker", async () => {
    const h = harness({ marker: true });
    expect(await checkAndReadAccounts(h.deps)).toEqual({ outcome: GOOD, accounts: { ok: true, read: 2 } });
    expect(h.calls).toEqual(["run", "readAccounts", "writeAccounts"]);
    expect(h.fns.leaseActive).not.toHaveBeenCalled();
    expect(h.fns.startLease).not.toHaveBeenCalled();
    expect(h.fns.writeAccounts).toHaveBeenCalledExactlyOnceWith(ENTRIES, VERSION, NOW);
  });

  it("emits the same marker the daily job does", async () => {
    const h = harness({ outcome: FAILED });
    await checkAndReadAccounts(h.deps);
    expect(h.fns.info).toHaveBeenCalledExactlyOnceWith(OPS_EVENTS.updateCheckFailed, expect.objectContaining({ accountsRead: 2 }));
  });

  it("resolves with the outcome and the refresh's error when the account refresh throws", async () => {
    const failure = Object.assign(new Error("decrypt failed"), { name: "DecryptFailure" });
    const h = harness();
    h.fns.readAccounts.mockRejectedValueOnce(failure);
    expect(await checkAndReadAccounts(h.deps)).toEqual({ outcome: GOOD, accounts: { ok: false, error: failure } });
    expect(h.fns.writeAccounts).not.toHaveBeenCalled();
    expect(h.fns.info).toHaveBeenCalledExactlyOnceWith(OPS_EVENTS.updateCheckOk, expect.objectContaining({ accountsRead: null }));
  });

  it("resolves the same way when storing the accounts throws", async () => {
    const failure = new Error("write failed");
    const h = harness();
    h.fns.writeAccounts.mockRejectedValueOnce(failure);
    expect(await checkAndReadAccounts(h.deps)).toEqual({ outcome: GOOD, accounts: { ok: false, error: failure } });
  });
});
