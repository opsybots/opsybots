// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { ONBOARDING_AGENTS, agentDeployParams } from "./agents";

describe("onboarding agents", () => {
  it("lists all onboardable agents with their CFN param names (ten onboardable agents)", () => {
    expect(ONBOARDING_AGENTS.map((a) => a.id)).toEqual([
      "cost-watchdog",
      "iam-auditor",
      "security-scanner",
      "drift-watcher",
      "reliability-scanner",
      "performance-scanner",
      "commitment-scanner",
      "sunset-scanner",
      "threat-scanner",
      "quantum-scanner",
    ]);
    expect(ONBOARDING_AGENTS.map((a) => a.cfnParam)).toEqual([
      "DeployCostWatchdog",
      "DeployIamAuditor",
      "DeploySecurityScanner",
      "DeployDriftWatcher",
      "DeployReliabilityScanner",
      "DeployPerformanceScanner",
      "DeployCommitmentScanner",
      "DeploySunsetScanner",
      "DeployThreatScanner",
      "DeployQuantumScanner",
    ]);
  });

  it("maps a selected subset to yes/no across EVERY Deploy param", () => {
    expect(agentDeployParams(["cost-watchdog"])).toEqual({
      DeployCostWatchdog: "yes",
      DeployIamAuditor: "no",
      DeploySecurityScanner: "no",
      DeployDriftWatcher: "no",
      DeployReliabilityScanner: "no",
      DeployPerformanceScanner: "no",
      DeployCommitmentScanner: "no",
      DeploySunsetScanner: "no",
      DeployThreatScanner: "no",
      DeployQuantumScanner: "no",
    });
    expect(agentDeployParams(["cost-watchdog", "security-scanner"])).toEqual({
      DeployCostWatchdog: "yes",
      DeployIamAuditor: "no",
      DeploySecurityScanner: "yes",
      DeployDriftWatcher: "no",
      DeployReliabilityScanner: "no",
      DeployPerformanceScanner: "no",
      DeployCommitmentScanner: "no",
      DeploySunsetScanner: "no",
      DeployThreatScanner: "no",
      DeployQuantumScanner: "no",
    });
    expect(agentDeployParams(["reliability-scanner"])).toEqual({
      DeployCostWatchdog: "no",
      DeployIamAuditor: "no",
      DeploySecurityScanner: "no",
      DeployDriftWatcher: "no",
      DeployReliabilityScanner: "yes",
      DeployPerformanceScanner: "no",
      DeployCommitmentScanner: "no",
      DeploySunsetScanner: "no",
      DeployThreatScanner: "no",
      DeployQuantumScanner: "no",
    });
  });
});
