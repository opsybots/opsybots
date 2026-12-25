// SPDX-License-Identifier: Apache-2.0
import { requireRole } from "@/lib/auth/rbac";
import { Forbidden } from "@/lib/auth/errors";
import { ConnectWizard } from "./wizard";
import { ONBOARDING_AGENTS } from "@/lib/onboarding/agents";
import { SUPPORTED_HOME_REGIONS } from "@/lib/onboarding/launch-url";

/** `?mode=existing` opens the "Connect agents already deployed" form (customer-edition cutover spec
 *  4.2.1), so a guide can link straight to it. */
export default async function ConnectAccountPage({
  searchParams,
}: {
  searchParams: Promise<{ mode?: string }>;
}) {
  try {
    await requireRole("admin");
  } catch (err) {
    if (err instanceof Forbidden) {
      return <p className="p-6 text-sm text-fg-muted">Connecting accounts requires an admin role.</p>;
    }
    throw err; // NoAccessError → fail closed (handled by middleware/layout)
  }
  const { mode } = await searchParams;
  return (
    <div className="p-2">
      <ConnectWizard
        agents={ONBOARDING_AGENTS}
        regions={SUPPORTED_HOME_REGIONS}
        initialMode={mode === "existing" ? "existing" : "deploy"}
      />
    </div>
  );
}
