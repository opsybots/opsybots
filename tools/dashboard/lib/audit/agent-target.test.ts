// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { agentTarget } from "./agent-target";

describe("agentTarget", () => {
  it("names the agent from the registry and the account it ran on", () => {
    expect(agentTarget("cost-watchdog", "Production")).toEqual({
      type: "agent",
      id: "cost-watchdog",
      label: "Cost Watchdog on Production",
    });
  });

  // The gate records a denial before the account has been read, so only the agent is known.
  it("names the agent alone when no account label is given", () => {
    expect(agentTarget("security-scanner")).toEqual({
      type: "agent",
      id: "security-scanner",
      label: "Guardrail Auditor",
    });
  });

  // The id reaches the gate straight from the client and is recorded on a denial before anything
  // has checked it, so only a registry name may become label text, never the raw id.
  it("leaves the label off for an id the registry does not know", () => {
    expect(agentTarget("not-an-agent", "Production")).toEqual({ type: "agent", id: "not-an-agent" });
    expect(agentTarget("constructor", "Production")).toEqual({ type: "agent", id: "constructor" });
    expect(agentTarget("__proto__")).toEqual({ type: "agent", id: "__proto__" });
  });
});
