// SPDX-License-Identifier: Apache-2.0
import { compareVersions } from "./version";
import type { LambdaState } from "@/lib/aws/lambda";

/**
 * The structural minimum this needs: anything carrying a LambdaState.
 *
 * Deliberately NOT `AgentSummary`. /practices holds `AgentViewFull[]` (buildAgentView over the
 * summaries), and both types carry the same `lambda`, so widening to the shared subset lets one
 * implementation serve both instead of a second copy free to drift. Same reasoning as SlimFinding
 * being a structural subset of AggregatedFinding.
 *
 * It reads `lambda.artifact_version` rather than AgentSummary's top-level `artifact_version`
 * because the latter is derived FROM it (discover.ts, toSummary) and AgentView does not carry it.
 */
export interface HasLambda {
  lambda: LambdaState;
}

/**
 * Deployed, with a version that parses AND is strictly behind `latest`. compareVersions also returns
 * "unknown" for a missing or unparseable version, and health.ts treats that as upgrade-available for
 * its table badge; this does not. A badge in a table is a hedged claim the reader can inspect, while
 * naming an agent as the CAUSE of something (or naming its version) on a version we could not read is
 * a confident-but-unverified statement. The two surfaces therefore disagree on a pre-v0.5.0 account
 * with no ARTIFACT_VERSION env, which is the intended tradeoff.
 */
function knownBehind(deployed: boolean, version: string | null | undefined, latest: string): boolean {
  return deployed && compareVersions(version, latest) === "outdated";
}

const lambdaBehind = (agent: HasLambda, latest: string) =>
  knownBehind(agent.lambda.exists, agent.lambda.artifact_version, latest);

/**
 * The agent ids whose deployed bundle is KNOWN to be behind `latest`.
 *
 * Only a version that parses AND is strictly behind counts (`knownBehind`), so "unknown" never
 * accuses an agent. That matters because the caller uses this to attribute a CAUSE. An agent whose
 * version is missing or does not parse (a deployment that predates the version env, or a tag such as
 * `git-<sha>`) lands in the unknown bucket and is never blamed.
 *
 * Takes the agent id alongside the lambda because the id is what a practice row's backing check is
 * keyed on; HasLambda alone cannot answer "is THIS check's agent behind".
 */
export function outdatedAgentIds(
  agents: readonly (HasLambda & { agentId: string })[],
  latest: string,
): Set<string> {
  return new Set(agents.filter((a) => lambdaBehind(a, latest)).map((a) => a.agentId));
}

/**
 * The one version every agent KNOWN to be behind `latest` is on, or null when none is behind or they
 * are on more than one. /practices' empty state names it ("Your agents are on v0.31.0."), and naming
 * one version for agents that span several would report a version the fleet does not have.
 *
 * Pure, and it reads the views /practices already loaded, so it costs no extra AWS call: a deployed
 * version otherwise needs a cross-account Lambda GetFunction per agent.
 */
export function outdatedVersion(agents: readonly HasLambda[], latest: string): string | null {
  const versions = new Set(agents.filter((a) => lambdaBehind(a, latest)).map((a) => a.lambda.artifact_version));
  return versions.size === 1 ? ([...versions][0] ?? null) : null;
}

/**
 * Whether any deployed agent in an account's health rows (`AgentHealthRow`, lib/fleet/health.ts) is
 * KNOWN to be behind `latest`. The account page's update line reads it, NOT the rows'
 * `upgradeAvailable`: that one counts an unreadable version as needing an upgrade (#362, right for the
 * version badge), while Settings, Updates calls such an account "Couldn't check", so the account page
 * claiming it is part of the update would contradict the page it links to.
 */
export function anyKnownBehind(
  rows: readonly { deployed: boolean; artifactVersion: string | null }[],
  latest: string,
): boolean {
  return rows.some((r) => knownBehind(r.deployed, r.artifactVersion, latest));
}
