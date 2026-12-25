// SPDX-License-Identifier: Apache-2.0
/**
 * Stable audit event names. Frozen the way OPS_EVENTS is, because these strings are written into
 * audit_events rows and read back by the Activity view: renaming one silently orphans every row
 * already written under the old name. Add new names, never rewrite existing ones.
 *
 * Naming is noun.verb_past_tense. Every entry must also be named by at least one action in
 * lib/audit/coverage.ts, enforced by the "every catalog event is recorded by at least one covered
 * action" test in lib/audit/coverage.test.ts (a catalog entry nothing ever writes is either dead or
 * missing its wiring).
 */
export const AUDIT_ACTIONS = {
  // Access and identity
  memberRoleChanged: "member.role_changed",
  memberScopeChanged: "member.scope_changed",
  memberRemoved: "member.removed",
  // Customer edition (spec 4.5): an admin creates a teammate's login directly, and can resend its
  // temporary password until they first sign in. The install bootstrap records member.added and
  // member.role_changed too, with detail.via = "install" and no actor user (plan deviation 1).
  memberAdded: "member.added",
  memberLoginResent: "member.login_resent",
  // An admin replaced a member's password with a temporary one that Cognito emailed. A failure's
  // detail names the step it stopped at. The password is never in the record.
  memberPasswordReset: "member.password_reset",
  loginSucceeded: "auth.login_succeeded",
  loginFailed: "auth.login_failed",
  mfaEnrolled: "auth.mfa_enrolled",
  mfaDisabled: "auth.mfa_disabled",
  passwordChanged: "auth.password_changed",
  profileNameChanged: "profile.name_changed",
  // The named Slack channels. Access, not posture: a channel decides who reads a brief.
  slackChannelAdded: "slack_channel.added",
  slackChannelChanged: "slack_channel.changed",
  slackChannelRemoved: "slack_channel.removed",
  // Security posture
  suppressionAdded: "suppression.added",
  suppressionSaved: "suppression.saved",
  accountRenamed: "account.renamed",
  accountConnected: "account.connected",
  accountDisconnected: "account.disconnected",
  accountTeardownConfirmed: "account.teardown_confirmed",
  agentRunTriggered: "agent.run_triggered",
  agentPaused: "agent.paused",
  agentResumed: "agent.resumed",
  agentCadenceChanged: "agent.cadence_changed",
  // An AI agent read findings through the MCP server. Recorded once per person, app, account and
  // UTC day, not once per call (lib/mcp/record.ts).
  agentAppReadFindings: "agent_app.read_findings",
  // Reports
  reportRegenerateRequested: "report.regenerate_requested",
} as const;

/**
 * Events nothing records any more. An install's stored rows still carry them, and rows are never
 * rewritten, so the Activity view keeps a wording for each. license.installed: versions before v2.0.0
 * took a license, and an admin (or the stack) installed it.
 */
export const RETIRED_AUDIT_ACTIONS = { licenseInstalled: "license.installed" } as const;

export type AuditAction =
  | (typeof AUDIT_ACTIONS)[keyof typeof AUDIT_ACTIONS]
  | (typeof RETIRED_AUDIT_ACTIONS)[keyof typeof RETIRED_AUDIT_ACTIONS];

/** Every event the dashboard records today, for validation and for the drift gate. */
export const ALL_AUDIT_ACTIONS: readonly AuditAction[] = Object.values(AUDIT_ACTIONS);

export type AuditOutcome = "success" | "denied" | "failed";

export type AuditTargetType =
  | "membership"
  | "suppression"
  | "connected_account"
  | "agent"
  | "user"
  | "license"
  | "slack_channel";

export interface TargetRef {
  type: AuditTargetType;
  id: string;
  label?: string;
}
