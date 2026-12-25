// SPDX-License-Identifier: Apache-2.0
// Reads DEPLOY_PARAMS_DATA straight from the generated module, not from ./update-url: a client
// component imports this file, so it takes only the type from update-url and none of its code.
import type { DeployParamName } from "./update-url";
import { DEPLOY_PARAMS_DATA, ONBOARDING_AGENTS_DATA } from "../agents.generated";

export interface OnboardingAgent {
  id: string;
  label: string;
  /** The agent's `Deploy<Agent>` CFN param. Typed so a typo or a new agent whose param
   *  isn't wired into DEPLOY_PARAMS/STACK_PARAM_NAMES is a compile error, not a runtime gap. */
  cfnParam: DeployParamName;
  /** Ticked when an account is connected, as the install template turns it on by default. */
  onByDefault: boolean;
}

/** The template's `Default: "yes"` agents. The connect wizard's test holds this to the template. */
const ON_BY_DEFAULT: ReadonlySet<string> = new Set([
  "cost-watchdog",
  "iam-auditor",
  "security-scanner",
  "drift-watcher",
]);

/** The agents a customer can self-deploy, in display order. Derived from agents.manifest.json.
 *  The manifest's cfnParam is validated against DEPLOY_PARAMS (same generated source) by
 *  `make check-agents`, so the cast is sound. */
export const ONBOARDING_AGENTS: OnboardingAgent[] = ONBOARDING_AGENTS_DATA.map((a) => ({
  id: a.id,
  label: a.label,
  cfnParam: a.cfnParam as DeployParamName,
  onByDefault: ON_BY_DEFAULT.has(a.id),
}));

/** Turn a selected-agent-id list into the template's per-agent yes/no params. Emits EVERY Deploy*
 *  param explicitly (so an un-offered agent is a definite "no"), keyed off the offered agents a
 *  customer can actually select. */
export function agentDeployParams(selectedIds: string[]): Record<DeployParamName, "yes" | "no"> {
  const selected = new Set(selectedIds);
  const selectedParams = new Set(
    ONBOARDING_AGENTS.filter((a) => selected.has(a.id)).map((a) => a.cfnParam),
  );
  return Object.fromEntries(
    DEPLOY_PARAMS_DATA.map((p) => [p, selectedParams.has(p) ? "yes" : "no"]),
  ) as Record<DeployParamName, "yes" | "no">;
}
