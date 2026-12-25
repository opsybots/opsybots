// SPDX-License-Identifier: Apache-2.0
/**
 * One rail cluster. Rows sit tight inside it (gap-0.5) while the parent's gap-3 separates one
 * cluster from the next, so the whitespace alone carries the grouping.
 *
 * It used to render a small-caps heading ("MONITOR", "PLATFORM", "MANAGE"). Those were removed:
 * five obvious destinations do not need to be told they are things you monitor, and the headings
 * cost a row of vertical space each on a rail that is otherwise dense. The component stays rather
 * than being inlined, because it is the single definition of the intra-cluster gap and three call
 * sites depend on that spacing matching.
 */
export function NavGroup({ children }: { children: React.ReactNode }) {
  return <div className="flex flex-col gap-0.5">{children}</div>;
}
