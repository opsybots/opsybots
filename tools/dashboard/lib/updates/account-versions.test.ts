// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import type { LambdaState } from "@/lib/aws/lambda";
import type { Account } from "@/lib/multiaccount/registry";
import { ACCOUNT_VERSIONS_FANOUT, readAccountVersions } from "./account-versions";

const NOW = new Date("2026-10-19T10:15:30.123Z");

function account(accountId: string): Account {
  return {
    accountId,
    label: `Account ${accountId}`,
    roleArn: `arn:aws:iam::${accountId}:role/opsybots-reader`,
    externalId: "external-id",
    region: "us-east-1",
    resourcePrefix: "opsybots",
  };
}

/** A Lambda that exists and reports `version` (undefined leaves ARTIFACT_VERSION unset). */
function deployed(agentId: string, version: string | undefined): LambdaState {
  return {
    exists: true,
    function_name: `opsybots-${agentId}`,
    ...(version === undefined ? {} : { artifact_version: version }),
  };
}

function absent(agentId: string): LambdaState {
  return { exists: false, function_name: `opsybots-${agentId}` };
}

/** A describe that answers from a table of agent id to state, and throws for an id marked `throw`. */
function describeFrom(table: Record<string, LambdaState | "throw">) {
  return async (_account: Account, agentId: string): Promise<LambdaState> => {
    const entry = table[agentId];
    if (entry === undefined) return absent(agentId);
    if (entry === "throw") throw new Error("AccessDenied");
    return entry;
  };
}

const A = "111122223333";
const AGENTS = ["cost-watchdog", "iam-auditor", "security-scanner"];

describe("readAccountVersions (check-in and updates spec 4.4)", () => {
  it("takes the lowest version by numbers, ignoring a -main suffix when comparing", async () => {
    const out = await readAccountVersions(
      [account(A)],
      AGENTS,
      describeFrom({
        "cost-watchdog": deployed("cost-watchdog", "v0.42.0"),
        "iam-auditor": deployed("iam-auditor", "v0.41.0"),
        "security-scanner": deployed("security-scanner", "v0.42.0-main.abc1234"),
      }),
      NOW,
    );
    expect(out).toEqual([
      { connectedAccountId: A, awsAccountId: A, lowest: "v0.41.0", readAt: NOW.toISOString() },
    ]);
  });

  it("writes back the lowest agent's own string, suffix included", async () => {
    const out = await readAccountVersions(
      [account(A)],
      AGENTS,
      describeFrom({
        "cost-watchdog": deployed("cost-watchdog", "v0.43.0"),
        "iam-auditor": deployed("iam-auditor", "v0.42.0-main.abc1234"),
        "security-scanner": deployed("security-scanner", "v0.43.0"),
      }),
      NOW,
    );
    expect(out[0]?.lowest).toBe("v0.42.0-main.abc1234");
  });

  it("compares numbers, not text: v0.9.0 is lower than v0.10.0", async () => {
    const out = await readAccountVersions(
      [account(A)],
      AGENTS,
      describeFrom({
        "cost-watchdog": deployed("cost-watchdog", "v0.10.0"),
        "iam-auditor": deployed("iam-auditor", "v0.9.0"),
      }),
      NOW,
    );
    expect(out[0]?.lowest).toBe("v0.9.0");
  });

  it("breaks a tie between equal numbers by agent order, whatever finishes first", async () => {
    const describe = async (_a: Account, agentId: string): Promise<LambdaState> => {
      // The first agent answers last, so completion order is the reverse of agent order.
      await new Promise((r) => setTimeout(r, agentId === "cost-watchdog" ? 10 : 0));
      return deployed(agentId, agentId === "cost-watchdog" ? "v0.42.0" : "v0.42.0-main.abc1234");
    };
    const out = await readAccountVersions([account(A)], AGENTS, describe, NOW);
    expect(out[0]?.lowest).toBe("v0.42.0");
  });

  it("is unknown when an existing agent's version does not parse", async () => {
    const out = await readAccountVersions(
      [account(A)],
      AGENTS,
      describeFrom({
        "cost-watchdog": deployed("cost-watchdog", "v0.42.0"),
        "iam-auditor": deployed("iam-auditor", "latest"),
      }),
      NOW,
    );
    expect(out[0]?.lowest).toBe("unknown");
  });

  it("is unknown when an existing agent reports no version at all", async () => {
    const out = await readAccountVersions(
      [account(A)],
      AGENTS,
      describeFrom({
        "cost-watchdog": deployed("cost-watchdog", "v0.42.0"),
        "iam-auditor": deployed("iam-auditor", undefined),
      }),
      NOW,
    );
    expect(out[0]?.lowest).toBe("unknown");
  });

  it("is unknown when describe throws for any agent, and other accounts are unaffected", async () => {
    const B = "444455556666";
    const describe = async (acct: Account, agentId: string): Promise<LambdaState> => {
      if (acct.accountId === A && agentId === "iam-auditor") throw new Error("AccessDenied");
      return deployed(agentId, "v0.42.0");
    };
    const out = await readAccountVersions([account(A), account(B)], AGENTS, describe, NOW);
    expect(out.map((e) => [e.awsAccountId, e.lowest])).toEqual([
      [A, "unknown"],
      [B, "v0.42.0"],
    ]);
  });

  it("stops asking an account's remaining agents once one of them has failed", async () => {
    const agents = Array.from({ length: 9 }, (_, i) => `agent-${i}`);
    let calls = 0;
    const describe = async (): Promise<LambdaState> => {
      calls += 1;
      throw new Error("AccessDenied");
    };
    const out = await readAccountVersions([account(A)], agents, describe, NOW);
    expect(out[0]?.lowest).toBe("unknown");
    expect(calls).toBeLessThan(agents.length);
  });

  it("is none when no agent's Lambda exists, even if an absent one carries a stray version", async () => {
    const out = await readAccountVersions(
      [account(A)],
      AGENTS,
      describeFrom({ "cost-watchdog": { ...absent("cost-watchdog"), artifact_version: "junk" } }),
      NOW,
    );
    expect(out[0]?.lowest).toBe("none");
  });

  it("is none for an account when there are no agents to ask about", async () => {
    const out = await readAccountVersions([account(A)], [], describeFrom({}), NOW);
    expect(out[0]?.lowest).toBe("none");
  });

  it("returns nothing for no accounts", async () => {
    expect(await readAccountVersions([], AGENTS, describeFrom({}), NOW)).toEqual([]);
  });

  it("keeps at most four describe calls in flight, across accounts and agents", async () => {
    expect(ACCOUNT_VERSIONS_FANOUT).toBe(4);
    const accounts = Array.from({ length: 7 }, (_, i) => account(String(100000000000 + i)));
    let inFlight = 0;
    let peak = 0;
    const describe = async (_a: Account, agentId: string): Promise<LambdaState> => {
      inFlight += 1;
      peak = Math.max(peak, inFlight);
      await new Promise((r) => setTimeout(r, 2));
      inFlight -= 1;
      return deployed(agentId, "v0.42.0");
    };
    const out = await readAccountVersions(accounts, AGENTS, describe, NOW);
    expect(out).toHaveLength(7);
    expect(peak).toBe(4);
  });

  it("returns one entry per account in the order given, whatever finishes first", async () => {
    const ids = ["111111111111", "222222222222", "333333333333"];
    const delays: Record<string, number> = { "111111111111": 15, "222222222222": 5, "333333333333": 0 };
    const describe = async (acct: Account, agentId: string): Promise<LambdaState> => {
      await new Promise((r) => setTimeout(r, delays[acct.accountId]));
      return deployed(agentId, acct.accountId === "222222222222" ? "v0.40.0" : "v0.42.0");
    };
    const out = await readAccountVersions(ids.map(account), ["cost-watchdog"], describe, NOW);
    expect(out.map((e) => [e.awsAccountId, e.lowest])).toEqual([
      ["111111111111", "v0.42.0"],
      ["222222222222", "v0.40.0"],
      ["333333333333", "v0.42.0"],
    ]);
  });

  it("stamps every entry with the instant it was given", async () => {
    const out = await readAccountVersions(
      [account(A), account("444455556666")],
      ["cost-watchdog"],
      describeFrom({ "cost-watchdog": deployed("cost-watchdog", "v0.42.0") }),
      NOW,
    );
    expect(out.map((e) => e.readAt)).toEqual(["2026-10-19T10:15:30.123Z", "2026-10-19T10:15:30.123Z"]);
  });
});
