// SPDX-License-Identifier: Apache-2.0
// Pure post-onboarding reconfigure model. No I/O — safe to import on the client.
import { ONBOARDING_AGENTS, agentDeployParams } from "@/lib/onboarding/agents";
import type { StackParamName } from "@/lib/onboarding/update-url";

/** Mirrors OnboardingInput.scanRegions (lib/onboarding/input.ts): comma-separated AWS regions. */
const REGION_LIST = /^[a-z0-9-]+(\s*,\s*[a-z0-9-]+)*$/;

export interface DeployedAgentView {
  agentId: string;
  deployed: boolean;
  regions: string | null;
  orgContext: string | null;
}

export interface DeployedConfig {
  agentIds: string[];
  regions: string | null;
  orgContext: string | null;
}

export interface ReconfigureForm {
  agentIds: string[];
  regions: string;
  orgContext: string;
}

export type ReconfigureDiff =
  | { ok: false; error: string }
  | { ok: true; noop: boolean; change: Partial<Record<StackParamName, string>>; humanDiff: string[] };

/** Derive the deployed config from per-agent views (deployed Lambdas + their REGIONS/ORG_CONTEXT env). */
export function deployedConfig(views: DeployedAgentView[]): DeployedConfig {
  const deployed = views.filter((v) => v.deployed);
  return {
    agentIds: deployed.map((v) => v.agentId).sort(),
    regions: deployed.map((v) => v.regions).find((r) => r != null) ?? null,
    orgContext: deployed.map((v) => v.orgContext).find((o) => o != null) ?? null,
  };
}

const norm = (s: string): string =>
  s.split(",").map((x) => x.trim()).filter(Boolean).sort().join(",");

/** Compare desired form vs current deployed config → the minimal changed-param map + human diff. */
export function diffReconfigure(current: DeployedConfig, form: ReconfigureForm): ReconfigureDiff {
  if (form.agentIds.length === 0) {
    return {
      ok: false,
      error: "Keep at least one agent deployed. To remove all agents, use Disconnect (keep findings).",
    };
  }
  const regions = form.regions.trim();
  if (!REGION_LIST.test(regions)) {
    return { ok: false, error: "Enter comma-separated AWS regions, e.g. us-east-1, us-west-2." };
  }

  const change: Partial<Record<StackParamName, string>> = {};
  const humanDiff: string[] = [];

  const want = agentDeployParams(form.agentIds);
  if (!ONBOARDING_AGENTS.some((a) => want[a.cfnParam] === "yes")) {
    return {
      ok: false,
      error: "Keep at least one agent deployed. To remove all agents, use Disconnect (keep findings).",
    };
  }
  const have = agentDeployParams(current.agentIds);
  for (const a of ONBOARDING_AGENTS) {
    if (want[a.cfnParam] !== have[a.cfnParam]) {
      change[a.cfnParam] = want[a.cfnParam];
      humanDiff.push(
        `${a.label}: ${have[a.cfnParam] === "yes" ? "deployed → removed" : "not deployed → deployed"}`,
      );
    }
  }

  const normForm = norm(regions);
  if (normForm !== norm(current.regions ?? "")) {
    change.Regions = normForm;
    humanDiff.push(`Scan regions: ${current.regions ?? "unknown"} → ${normForm}`);
  }

  const org = form.orgContext.trim();
  if (org !== (current.orgContext ?? "").trim()) {
    change.OrgContext = org;
    humanDiff.push("About your organization: changed");
  }

  return { ok: true, noop: Object.keys(change).length === 0, change, humanDiff };
}
