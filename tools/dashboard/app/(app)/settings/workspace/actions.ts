// SPDX-License-Identifier: Apache-2.0
"use server";
import { revalidatePath } from "next/cache";
import { requireRole } from "@/lib/auth/rbac";
import { Forbidden } from "@/lib/auth/errors";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getTenantRepo } from "@/lib/tenancy/tenant-repo";
import { WorkspaceName } from "@/lib/tenancy/workspace-name";

export type ActionResult = { ok: true } | { ok: false; message: string };

/** Deliberately unaudited: the workspace-settings event category is deferred from v1 (spec 3). */
export async function renameWorkspace(name: string): Promise<ActionResult> {
  try {
    await requireRole("admin");
  } catch (e) {
    if (e instanceof Forbidden) {
      return { ok: false, message: "Renaming a workspace requires an admin role." };
    }
    throw e;
  }

  const parsed = WorkspaceName.safeParse(name);
  if (!parsed.success) {
    return { ok: false, message: "Enter a workspace name of 1 to 100 characters." };
  }

  const { tenantId } = await resolveTenant();
  await getTenantRepo().rename(tenantId, parsed.data);
  revalidatePath("/settings/workspace");
  revalidatePath("/", "layout"); // the rail shows the name
  return { ok: true };
}
