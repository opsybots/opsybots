// SPDX-License-Identifier: Apache-2.0
import type { EnsureInstallInput, EnsureInstallResult } from "./bootstrap";
import { describeInstall } from "./bootstrap-cli";
import { SUCCESS, failed, failedFromError, type CfnEvent, type CfnOutcome } from "./cfn";
import type { Healthy } from "./smoke";
import { parseThisAccount, type ThisAccount } from "./this-account";

/**
 * The Install custom resource (customer-edition install package spec 4.6), the stack's last step: the
 * smoke check through SmokeUrl, then ensureInstall. On a create, ensureInstall is where Cognito emails
 * the admin, so that email is the last thing a successful create does; on an update it is the
 * break-glass, and recreates nothing that exists.
 *
 * It also registers this AWS account (one stack for the dashboard's own account): ThisAccount is parsed
 * before the smoke check, so a malformed one fails at once, and ensureInstall's beforeAdmin hook writes
 * the account's row as managed by this stack when ThisAccount is present, or clears this stack's marker
 * when it is absent, before the admin's email. On a rollback it registers again, best effort, when the
 * restored properties carry ThisAccount, and never clears.
 *
 * A step the watchdog abandoned stops at its next side effect: ensureInstall checks the signal first (cfn.ts's serve).
 */
export interface InstallStepDeps {
  isRollingBack(): Promise<boolean>;
  waitForHealthy(url: string): Promise<Healthy>;
  ensureInstall(input: EnsureInstallInput, beforeAdmin?: () => Promise<void>): Promise<EnsureInstallResult>;
  /** Registers this account (parsed) or clears the dashboard stack's marker on it (null). */
  thisAccount(event: CfnEvent, parsed: ThisAccount | null): Promise<void>;
  log(message: string): void;
}

function str(props: Record<string, unknown>, key: string): string {
  const v = props[key];
  return typeof v === "string" ? v : "";
}

export async function runInstall(event: CfnEvent, deps: InstallStepDeps, signal?: AbortSignal): Promise<CfnOutcome> {
  if (event.RequestType === "Delete") return SUCCESS;
  if (event.RequestType === "Update" && (await deps.isRollingBack())) {
    deps.log(
      "the stack is rolling back: the previous properties pass through unchanged, and this account is registered again when they carry ThisAccount",
    );
    // The restored properties name the account as it was, so a failed "turn it off" update gets its
    // marker back. Best effort and never FAILED: a FAILED answer during a rollback strands the stack
    // in UPDATE_ROLLBACK_FAILED.
    const restored = parseThisAccount(event.ResourceProperties);
    if (restored !== null && restored !== "invalid") {
      try {
        await deps.thisAccount(event, restored);
      } catch (e) {
        deps.log(`restoring this account's registration during the rollback failed: ${e instanceof Error ? e.name : "error"}`);
      }
    }
    return SUCCESS;
  }
  const p = event.ResourceProperties;
  const parsed = parseThisAccount(p);
  if (parsed === "invalid") {
    return failed("The ThisAccount property is malformed, so this account cannot be registered. The stack rolls back.");
  }
  const version = str(p, "Version");
  const smokeUrl = str(p, "SmokeUrl");
  const health = await deps.waitForHealthy(smokeUrl);
  if (!health.ok) {
    return failed(
      `${version} did not pass its health check at ${smokeUrl} within five minutes (the last answer was ${health.last}). ` +
        "The stack rolls back.",
    );
  }
  const adminEmail = str(p, "AdminEmail");
  signal?.throwIfAborted();
  try {
    const result = await deps.ensureInstall(
      { organizationName: str(p, "OrganizationName"), adminEmail },
      () => deps.thisAccount(event, parsed),
    );
    for (const line of describeInstall(result, adminEmail)) deps.log(line);
  } catch (e) {
    return failedFromError(e, deps.log);
  }
  return SUCCESS;
}
