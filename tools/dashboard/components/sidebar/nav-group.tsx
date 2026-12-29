// SPDX-License-Identifier: Apache-2.0
import { cn } from "@/lib/utils";

/**
 * One rail cluster. The rail has two, the pages you read at the top and the places you manage at
 * the bottom, and the space between them is the whole grouping: neither has a heading, because a
 * handful of obvious destinations do not need to be told what they are. The component is the single
 * definition of the gap inside a cluster.
 */
export function NavGroup({ children, className }: { children: React.ReactNode; className?: string }) {
  return <div className={cn("flex flex-col gap-0.5", className)}>{children}</div>;
}
