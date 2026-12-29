// SPDX-License-Identifier: Apache-2.0
/**
 * The Agents section heading, shared by the two components that can render it.
 *
 * `AgentsExplorer` renders it on the success path and `FleetAgentGrid` renders it on its own
 * error path, so the section keeps its identity when it fails instead of leaving an unlabelled
 * banner that reads as the whole page having failed. Both used to spell out the same literal and
 * the same class string, with a comment promising they matched; sharing one component is what
 * actually stops them drifting.
 */
export function AgentsHeading() {
  return <h2 className="text-sm font-bold tracking-tight text-fg">Agents</h2>;
}
