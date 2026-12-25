// SPDX-License-Identifier: Apache-2.0
import { AUDIT_ACTIONS } from "./actions";
import type { AuditAction } from "./actions";

/** Events recorded by a route rather than a server action. The file must name the action. */
export const ROUTE_RECORDED: Record<string, AuditAction> = {
  "lib/mcp/record.ts": AUDIT_ACTIONS.agentAppReadFindings,
};

/**
 * Which exported server action records which audit event.
 *
 * This is the drift gate, in the shape of agents.manifest.json plus `make check-agents`: a new
 * exported action that is not listed here fails the suite, so auditing cannot be forgotten by
 * someone who has never read the spec. `null` means deliberately unaudited, and the comment
 * beside it is the justification.
 *
 * A value can also be an ARRAY of `AuditAction`. Some actions genuinely record more than one
 * distinct event name from a single call: `completeNewPasswordAction` always writes
 * `passwordChanged` and conditionally also writes `loginSucceeded` when the result is a completed
 * sign-in, and `setAgentPaused` writes exactly one of `agentPaused`/`agentResumed` depending on
 * its `paused` argument. Picking one "primary" event and burying the other in a comment is not
 * machine-checkable: coverage.test.ts asserts every named event exists in `ALL_AUDIT_ACTIONS`, and
 * cannot see a commented-out one. An array is coverage.test.ts material, not just documentation.
 *
 * SCOPE, stated explicitly rather than left implicit: coverage.test.ts
 * enumerates every "use server" module under `app/` and `lib/` (recursively, both `.ts` and
 * `.tsx`, a file counted only when "use server" is in its DIRECTIVE PROLOGUE, i.e. the leading run
 * of standalone string-literal statements ECMAScript allows before any other statement; leading
 * whitespace, comments, and other directive strings like "use strict" ahead of it are skipped, not
 * required to be absent, so a page component's inline `action={async () => { "use server"; ... }}`
 * still does not count as its own file, since that directive sits deep inside a JSX prop rather
 * than at the top of the module) and asserts that set is EXACTLY `Object.keys(AUDIT_COVERAGE)`, in
 * both directions: a new file with no entry fails, and a stale entry for a deleted or renamed file
 * also fails. There is no carve-out: the discovery walk names no directory to skip (it passes over
 * only `node_modules` and dot-directories).
 *
 * Every file that carries a top-level "use server" directive IS in scope, including one
 * file that is NOT part of this feature's v1 catalog and was found only by running the
 * discovery walk by hand during a review pass: `lib/multiaccount/select-action.ts`. Its actions
 * are `null` below with their own reasons. This was a real decision, not a formality: the
 * alternative was narrowing SCAN_ROOTS to `app/(app)` and `app/(auth)` only (this feature's
 * originally-briefed footprint) and documenting those files as out of the walk entirely.
 * Scanning ALL of `app/` and `lib/` was chosen instead because a narrower root recreates exactly
 * the failure mode this fix exists to close: a real "use server" action file sitting quietly
 * outside whatever root someone last remembered to widen. Casting the widest net, with no named
 * exclusion, costs a few `null` entries and buys the property that the walk itself does not need
 * revisiting the next time a new top-level `app/*` surface is added.
 */
export const AUDIT_COVERAGE: Record<string, Record<string, AuditAction | AuditAction[] | null>> = {
  "app/(app)/members/actions.ts": {
    changeMemberRole: AUDIT_ACTIONS.memberRoleChanged,
    // Remove also deletes the Cognito login, and records the event with loginDeleted in its detail.
    removeMember: AUDIT_ACTIONS.memberRemoved,
    // Spec 4.5. addMember records member.added on every Add that commits, with previousRole,
    // membershipCreated and loginCreated in its detail, so the one event name stays true of an Add
    // that only restored a login or changed a role.
    addMember: AUDIT_ACTIONS.memberAdded,
    resendLogin: AUDIT_ACTIONS.memberLoginResent,
    resetPassword: AUDIT_ACTIONS.memberPasswordReset,
  },
  "app/(app)/members/scope-actions.ts": {
    // The pure core (D2's enforcement + the tenant-ownership filter) used to be exported from
    // this file too, purely so its test could drive it with no session or database. It moved to
    // its own module, app/(app)/members/scope-core.ts (not "use server", so it is never a
    // callable server-action endpoint and carries no entry here), which is what let this file's
    // audit-gate imports become static. See scope-core.ts's doc comment.
    setMemberScope: AUDIT_ACTIONS.memberScopeChanged,
  },
  "app/(app)/accounts/actions.ts": {
    checkConnection: null, // poll, see spec section 7.2
    // Read-only Bedrock preflight. Changes nothing, and the connect wizard fires it
    // automatically the moment an account goes active, so a row here would record a page
    // reaching a state rather than a person making a decision. Same reasoning as checkConnection,
    // and it is on plain requireRole for the same reason.
    checkBedrockAccess: null,
    // A read: the channel names the connect wizard shows once an account goes active.
    slackChannelsFor: null,
    renameConnection: AUDIT_ACTIONS.accountRenamed,
    removePending: AUDIT_ACTIONS.accountDisconnected,
    // Marks the account tearing_down, a reversible intermediate state cancelTeardown puts back.
    // The terminal event is recorded at confirmTeardown, once the stack is actually gone; v1 has
    // no event for the start step (spec section 6). Deliberately on plain requireRole, NOT
    // auditedGate: the only catalog name available here is account.teardown_confirmed, and a
    // denial filed under it renders as "alice tore down <account> (was denied)".
    startTeardown: null,
    confirmTeardown: AUDIT_ACTIONS.accountTeardownConfirmed,
    // Reverses startTeardown's status flip and removes nothing, so there is nothing net to
    // record. Plain requireRole for the same naming reason as startTeardown.
    cancelTeardown: null,
    triggerRun: AUDIT_ACTIONS.agentRunTriggered,
    pollForNewRun: null, // poll
    // Writes exactly one of the two, chosen by the `paused` argument. Never null: every call
    // records something, the branch just picks which event name.
    setAgentPaused: [AUDIT_ACTIONS.agentPaused, AUDIT_ACTIONS.agentResumed],
    startUpgrade: null, // multi-step; no state change until the customer applies it in AWS, and v1 has no upgrade event (spec section 6)
    recheckUpgrade: null, // poll
    // Marks the account disconnecting, a reversible intermediate state cancelDisconnect puts
    // back; the terminal event is recorded at confirmDisconnect. Plain requireRole, because a
    // denial filed under account.disconnected would read as "alice disconnected <account> (was
    // denied)".
    startDisconnect: null,
    confirmDisconnect: AUDIT_ACTIONS.accountDisconnected,
    // Reverses startDisconnect's status flip and disconnects nothing. Plain requireRole, same
    // naming reason.
    cancelDisconnect: null,
    setRuleCadence: AUDIT_ACTIONS.agentCadenceChanged,
    startReconfigure: null, // multi-step; v1 has no reconfigure event (spec section 6)
    recheckReconfigure: null, // poll
  },
  "app/(app)/agents/[agent_id]/suppressions/actions.ts": {
    saveSuppressions: AUDIT_ACTIONS.suppressionSaved,
    addSuppression: AUDIT_ACTIONS.suppressionAdded,
  },
  "app/(app)/settings/profile/actions.ts": {
    updateDisplayName: AUDIT_ACTIONS.profileNameChanged,
    changeMyPassword: AUDIT_ACTIONS.passwordChanged,
    disableMyTotp: AUDIT_ACTIONS.mfaDisabled,
  },
  "app/(app)/accounts/connect/actions.ts": {
    startOnboarding: AUDIT_ACTIONS.accountConnected,
    startExistingConnect: AUDIT_ACTIONS.accountConnected,
  },
  // Check-in and updates spec 4.7. Neither changes anything a person decided, so both are on plain
  // requireRole and record nothing. Check now runs the daily update check and account refresh once.
  // recheckAccountAction is an account step's Check again, a poll like recheckUpgrade, which it calls.
  "app/(app)/settings/updates/actions.ts": {
    checkNowAction: null,
    recheckAccountAction: null, // poll
  },
  "app/(app)/settings/workspace/actions.ts": {
    renameWorkspace: null, // workspace settings category deferred from v1, spec section 3
  },
  "app/(app)/settings/notifications/actions.ts": {
    setMyWeeklyEmail: null, // settings category deferred from v1
    // A save with an id is a change, one without is an add.
    saveSlackChannel: [AUDIT_ACTIONS.slackChannelAdded, AUDIT_ACTIONS.slackChannelChanged],
    removeSlackChannel: AUDIT_ACTIONS.slackChannelRemoved,
    // Posts a fixed sentence to a channel an admin already saved. It changes neither who reads a
    // brief nor what they read.
    testSlackChannel: null,
  },
  "app/(app)/reports/actions.ts": {
    requestReportRegenerate: AUDIT_ACTIONS.reportRegenerateRequested,
    pollReportRegenerate: null, // poll
  },
  "app/(app)/findings/actions.ts": {
    // Both are display/pagination reads off the agents' findings, not writes to any tenant or
    // account state. Nothing here is an "action" in the audited sense: there is no mutation for
    // an audit row to describe. Not in the original manifest draft; added on reconciliation
    // because this file was missed even though it lives under app/(app) and exports server
    // actions, which is exactly the drift this gate exists to catch.
    getFindingDetail: null,
    loadMoreFindings: null,
  },
  "app/(auth)/login/actions.ts": {
    // Writes loginSucceeded on a completed sign-in, loginFailed on a rejected password. Records
    // NEITHER on a blank-field early return (before signIn() is even called) or on a mid-flow
    // challenge (signIn() resolves "mfa" or "new_password_required" rather than "ok"); those are
    // not failures, they are not-yet-decided. Never both in one call.
    signInAction: [AUDIT_ACTIONS.loginSucceeded, AUDIT_ACTIONS.loginFailed],
    // Writes passwordChanged unconditionally (Cognito accepted the new password, which is the
    // event itself), PLUS loginSucceeded when the result is also a completed sign-in (a
    // FORCE_CHANGE_PASSWORD first login with no further challenge). Both rows can be true at
    // once: one says the credential changed, the other says a session was established.
    completeNewPasswordAction: [AUDIT_ACTIONS.passwordChanged, AUDIT_ACTIONS.loginSucceeded],
    // Writes loginSucceeded on an accepted code, loginFailed on an invalid/expired one, by the
    // same discipline as signInAction: this is a step in the sign-in flow, not a separate
    // MFA-specific event. NOT a step recorded by signInAction's outcome: submitMfaAction is a distinct server action with
    // its own recordAuthEvent calls, and an MFA-enabled user's successful login is recorded HERE,
    // not in signInAction, which never reaches its own loginSucceeded call for that user (it
    // returns the "mfa" challenge first).
    submitMfaAction: [AUDIT_ACTIONS.loginSucceeded, AUDIT_ACTIONS.loginFailed],
  },
  "app/(auth)/mfa/actions.ts": {
    beginEnrollAction: null, // starts a flow that may be abandoned
    confirmEnrollAction: AUDIT_ACTIONS.mfaEnrolled,
  },
  "app/(app)/settings/agent-access/actions.ts": {
    // Ends the caller's own sign-ins (this browser's and their agents'), as sign-out does, and
    // sign-out records nothing. It takes no argument and can only act on the caller's own access
    // cookie, so it needs no role check beyond being signed in.
    disconnectAgents: null,
  },
  "lib/multiaccount/select-action.ts": {
    // Sets a view-only cookie (which connected AWS account the UI is scoped to right now). Not a
    // tenant mutation and not security-relevant: nothing changes for any other member, and nothing
    // here is a decision an audit trail would need to explain later.
    setSelectedAccount: null,
    // Same shape as setSelectedAccount: sets the view-only cookie and navigates. Nothing changes
    // for any other member, and no decision here is one an audit trail would need to explain.
    openFleetForAccount: null,
  },
};
