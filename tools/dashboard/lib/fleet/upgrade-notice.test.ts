// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { anyKnownBehind, outdatedAgentIds, outdatedVersion, type HasLambda } from "./upgrade-notice";

/**
 * A deployed agent reporting `artifact` as its ARTIFACT_VERSION env, in the shape both callers hold
 * (an AgentView: its id and its Lambda state). The version lives on `lambda`, which is where
 * discover.ts reads it from, and an agent with no version carries no `artifact_version` at all.
 */
function agent(agentId: string, artifact: string | null, deployed = true): HasLambda & { agentId: string } {
  return {
    agentId,
    lambda: {
      exists: deployed,
      function_name: `x-${agentId}`,
      ...(artifact === null ? {} : { artifact_version: artifact }),
    },
  };
}

describe("outdatedAgentIds", () => {
  it("names only the deployed agents strictly behind the latest version", () => {
    const ids = outdatedAgentIds(
      [agent("a", "v1.0.0"), agent("b", "v1.2.3"), agent("c", "v1.1.0")],
      "v1.2.3",
    );
    expect([...ids].sort()).toEqual(["a", "c"]);
  });

  /**
   * The honesty rule. compareVersions returns "unknown" when the deployed version is missing or
   * unparseable, and health.ts treats that as upgrade-available for its table badge. A cause must
   * not accuse an agent it cannot prove is behind, so an unreadable version names no agent here.
   */
  it("never names an agent whose version cannot be read", () => {
    expect(outdatedAgentIds([agent("a", null), agent("b", "garbage")], "v1.2.3").size).toBe(0);
  });

  it("ignores agents that are not deployed, and one ahead of the latest version", () => {
    expect(outdatedAgentIds([agent("a", "v1.0.0", false), agent("b", "v2.0.0")], "v1.2.3").size).toBe(0);
  });

  it("names nothing when there are no agents at all", () => {
    expect(outdatedAgentIds([], "v1.2.3").size).toBe(0);
  });
});

describe("outdatedVersion", () => {
  it("names the version the agents behind share", () => {
    expect(outdatedVersion([agent("a", "v1.2.0"), agent("b", "v1.2.0"), agent("c", "v1.2.3")], "v1.2.3")).toBe("v1.2.0");
  });

  // Naming one of several versions would report a single version for a fleet that does not have one.
  it("names no version when the agents behind span more than one", () => {
    expect(outdatedVersion([agent("a", "v1.0.0"), agent("b", "v1.1.0")], "v1.2.3")).toBeNull();
  });

  it("names no version when no agent is known to be behind", () => {
    expect(outdatedVersion([agent("a", "v1.2.3"), agent("b", null), agent("c", "v1.0.0", false)], "v1.2.3")).toBeNull();
    expect(outdatedVersion([], "v1.2.3")).toBeNull();
  });

  it("ignores an agent whose version cannot be read beside one that is behind", () => {
    expect(outdatedVersion([agent("a", "v1.0.0"), agent("b", "garbage")], "v1.2.3")).toBe("v1.0.0");
  });
});

/**
 * The account page's update line (check-in and updates spec 4.7) reads this over the account's health
 * rows. Settings, Updates calls an account whose version cannot be read "Couldn't check", so the
 * account page may only say the account is part of the update when an agent is KNOWN to be behind;
 * an unreadable version must not make the two pages contradict each other.
 */
describe("anyKnownBehind", () => {
  const row = (artifactVersion: string | null, deployed = true) => ({ deployed, artifactVersion });

  it("is true when a deployed agent's version is behind the latest", () => {
    expect(anyKnownBehind([row("v1.2.3"), row("v1.2.0")], "v1.2.3")).toBe(true);
  });

  it("is false for a missing, unparseable or git-sha version, which Settings, Updates cannot check", () => {
    expect(anyKnownBehind([row(null)], "v1.2.3")).toBe(false);
    expect(anyKnownBehind([row("garbage")], "v1.2.3")).toBe(false);
    expect(anyKnownBehind([row("git-5d33795")], "v1.2.3")).toBe(false);
  });

  it("is false when every deployed agent is current or ahead", () => {
    expect(anyKnownBehind([row("v1.2.3"), row("v2.0.0")], "v1.2.3")).toBe(false);
  });

  it("ignores an agent that is not deployed, and is false with no rows", () => {
    expect(anyKnownBehind([row("v1.0.0", false)], "v1.2.3")).toBe(false);
    expect(anyKnownBehind([], "v1.2.3")).toBe(false);
  });

  it("is true when one agent is known behind beside one that cannot be read", () => {
    expect(anyKnownBehind([row(null), row("v1.0.0")], "v1.2.3")).toBe(true);
  });
});
