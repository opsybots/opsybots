// SPDX-License-Identifier: Apache-2.0
import { redirect } from "next/navigation";

export const dynamic = "force-dynamic";

export default function BriefRedirect() {
  redirect("/reports");
}
