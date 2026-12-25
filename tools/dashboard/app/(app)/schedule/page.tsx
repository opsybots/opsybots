// SPDX-License-Identifier: Apache-2.0
import { redirect } from "next/navigation";

/** The schedule hub moved into /fleet as a section below the agent grid. Kept as a redirect
 *  rather than deleted so existing links and bookmarks still land. */
export default function ScheduleRedirect() {
  redirect("/fleet");
}
