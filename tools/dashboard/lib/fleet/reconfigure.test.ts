// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { deployedConfig, diffReconfigure, type DeployedConfig } from "./reconfigure";

describe("deployedConfig", () => {
  it("collects deployed agent ids (sorted) + first non-null regions/orgContext", () => {
    const cfg = deployedConfig([
      { agentId: "security-scanner", deployed: true, regions: "us-east-1,us-west-2", orgContext: "a HIPAA org" },
      { agentId: "cost-watchdog", deployed: true, regions: "us-east-1,us-west-2", orgContext: "a HIPAA org" },
      { agentId: "iam-auditor", deployed: true, regions: null, orgContext: "a HIPAA org" },
    ]);
    expect(cfg.agentIds).toEqual(["cost-watchdog", "iam-auditor", "security-scanner"]);
    expect(cfg.regions).toBe("us-east-1,us-west-2");
    expect(cfg.orgContext).toBe("a HIPAA org");
  });
  it("ignores not-deployed agents; null config when none deployed", () => {
    const cfg = deployedConfig([{ agentId: "cost-watchdog", deployed: false, regions: null, orgContext: null }]);
    expect(cfg.agentIds).toEqual([]);
    expect(cfg.regions).toBeNull();
    expect(cfg.orgContext).toBeNull();
  });
  it("uses the first non-null regions/orgContext across deployed agents", () => {
    const cfg = deployedConfig([
      { agentId: "iam-auditor", deployed: true, regions: null, orgContext: null },
      { agentId: "cost-watchdog", deployed: true, regions: "eu-west-1", orgContext: "ctx" },
    ]);
    expect(cfg.regions).toBe("eu-west-1");
    expect(cfg.orgContext).toBe("ctx");
  });
});

const CURRENT: DeployedConfig = {
  agentIds: ["cost-watchdog", "iam-auditor"],
  regions: "us-east-1",
  orgContext: "an organization running on AWS",
};

describe("diffReconfigure", () => {
  it("is a no-op when the form matches current", () => {
    const d = diffReconfigure(CURRENT, {
      agentIds: ["cost-watchdog", "iam-auditor"],
      regions: "us-east-1",
      orgContext: "an organization running on AWS",
    });
    expect(d.ok).toBe(true);
    if (d.ok) {
      expect(d.noop).toBe(true);
      expect(d.change).toEqual({});
    }
  });
  it("rejects removing the last agent (routes to Disconnect)", () => {
    const d = diffReconfigure(CURRENT, { agentIds: [], regions: "us-east-1", orgContext: CURRENT.orgContext! });
    expect(d.ok).toBe(false);
    if (!d.ok) expect(d.error).toMatch(/Disconnect/);
  });
  it("rejects an all-unknown agent set (no real agent enabled)", () => {
    const d = diffReconfigure(CURRENT, { agentIds: ["typo-agent"], regions: "us-east-1", orgContext: CURRENT.orgContext! });
    expect(d.ok).toBe(false);
    if (!d.ok) expect(d.error).toMatch(/Disconnect/);
  });
  it("rejects an invalid region list", () => {
    const d = diffReconfigure(CURRENT, { agentIds: ["cost-watchdog"], regions: "US East!", orgContext: CURRENT.orgContext! });
    expect(d.ok).toBe(false);
    if (!d.ok) expect(d.error).toMatch(/regions/i);
  });
  it("emits Deploy* flips for added (yes) + removed (no) agents, leaving unchanged ones out", () => {
    const d = diffReconfigure(CURRENT, {
      agentIds: ["cost-watchdog", "security-scanner"],
      regions: "us-east-1",
      orgContext: CURRENT.orgContext!,
    });
    expect(d.ok).toBe(true);
    if (d.ok) {
      expect(d.change).toMatchObject({ DeployIamAuditor: "no", DeploySecurityScanner: "yes" });
      expect(d.change.DeployCostWatchdog).toBeUndefined();
      expect(d.noop).toBe(false);
    }
  });
  it("normalizes a regions change (drops spaces)", () => {
    const d = diffReconfigure(CURRENT, {
      agentIds: ["cost-watchdog", "iam-auditor"],
      regions: "us-east-1, us-west-2",
      orgContext: CURRENT.orgContext!,
    });
    expect(d.ok).toBe(true);
    if (d.ok) {
      expect(d.change.Regions).toBe("us-east-1,us-west-2");
      expect(d.humanDiff.join(" ")).toMatch(/Scan regions/);
    }
  });
  it("changes OrgContext when edited", () => {
    const d = diffReconfigure(CURRENT, {
      agentIds: ["cost-watchdog", "iam-auditor"],
      regions: "us-east-1",
      orgContext: "a HIPAA-regulated health system",
    });
    expect(d.ok).toBe(true);
    if (d.ok) {
      expect(d.change.OrgContext).toBe("a HIPAA-regulated health system");
      expect(d.humanDiff.join(" ")).toMatch(/About your organization/);
    }
  });
});
