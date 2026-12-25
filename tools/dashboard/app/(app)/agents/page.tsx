// SPDX-License-Identifier: Apache-2.0
import { redirect } from "next/navigation";

/** The agent index moved to /fleet, which merged it with the schedule roll-up. Agent DETAIL did
 *  not move: /agents/[agent_id] and its children are untouched, and this file does not shadow
 *  them. Kept as a redirect rather than deleted so existing links and bookmarks still land. */
export default function AgentsIndexRedirect() {
  redirect("/fleet");
}
