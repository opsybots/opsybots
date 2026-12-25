// SPDX-License-Identifier: Apache-2.0
/**
 * Structured operational markers for CloudWatch Logs.
 *
 * Each call emits ONE JSON line to stderr, so an operator can match one with a metric filter such
 * as `{ $.opsEvent = "<name>" }` and alarm on the count, which is how a broken subsystem (login,
 * report delivery) is told from a healthy one. The dashboard template adds no such filter: its
 * alarms are on function errors, the jobs heartbeat and WAF blocks, not on these names, and they
 * exist only when AlarmEmail is set (the WAF one also needs the WAF on). So a name here is a
 * contract with whatever filter an operator has added, and renaming one breaks it.
 *
 * Only the error NAME/type is logged, never the message or any user input, so markers cannot
 * leak an email or other PII into CloudWatch.
 */

/** Stable event names. Each is the `opsEvent` value of one marker line. */
export const OPS_EVENTS = {
  healthCheckFailed: "health_check_failed",
  loginFailure: "login_failure",
  /** An unauthenticated sign-in-shaped action POST arrived with no resolvable client IP, so the
   *  per-IP backstop could not run. Info: Cognito and the WAF still apply. */
  signinIpUnresolved: "signin_ip_unresolved",
  reportDeliveryFailure: "report_delivery_failure",
  /** An account's weekly brief has composed DEGRADED for DEGRADED_STUCK_ATTEMPTS consecutive
   *  generations at the same dataVersion, so it is not a transient Bedrock blip. It matters,
   *  because deliverReports and deliverSlackReports both skip degraded snapshots: that customer
   *  is silently getting no weekly brief at all, and nothing else says so. Sparse by
   *  construction, since warmSnapshot backs the retries off to at most a couple a day. Carries
   *  the account id, the attempt count and the week; never the failure text, which can name a
   *  customer resource. */
  briefDegradedStuck: "brief_degraded_stuck",
  /** The weekly brief's model call ran on the dashboard's OWN credentials because the customer's
   *  stack predates the Bedrock grant and answered AccessDenied. The brief still ships, so this
   *  is not a user failure; it is the only signal that an account is still outside the "inference
   *  runs in your own account" property, and the only way to count how many accounts have not
   *  upgraded. It stops once each account's Bedrock access is fixed.
   *
   *  NOT a residency event. The retry runs on the dashboard's own role but in the account's OWN
   *  region and geography, so nothing leaves the geography the customer chose; if that retry is
   *  refused too the brief degrades rather than moving. What it marks is an account whose Bedrock
   *  access is broken, and whose brief the dashboard's own account is paying for. The `geo` field
   *  says which geography the retry ran in. */
  briefInferenceFellBackToHub: "brief_inference_fell_back_to_hub",
  /** The weekly brief's model output broke a structural or privacy rule and was repaired
   *  (unknown pillar key, invented findingId, a candidate resource id in prose). The brief still
   *  ships, but a prompt or model change has started producing output the product has to
   *  correct. */
  briefContractViolation: "brief_contract_violation",
  /** INFO-level trace of the report-only prose heuristics (digits, currency, severity words, em
   *  dashes). Queried to decide whether those rules are worth tightening into repairs.
   *
   *  Expect near-constant volume, by design, not as a sign of a problem. The NUMERIC pattern
   *  (`/\d|\$/`) matches any digit anywhere, so ordinary technical prose trips it on things like
   *  "us-east-1", "TLS 1.2", or an agent count; SEVERITY_WORD matches "high" inside phrases like
   *  "high availability", not only a genuine severity claim. Both heuristics are report-only
   *  (the text is never altered, see reportProse in lib/brief-contract.ts), so this firing on
   *  most briefs is expected and not itself a defect. Use this marker to compare RELATIVE volume
   *  over time (a sudden spike or a sustained shift), never to treat any single occurrence as
   *  evidence something broke. */
  briefContractNotice: "brief_contract_notice",
  /** The email lane of the weekly report stood down for this pass because no sender address is
   *  configured (REPORT_FROM_EMAIL unset: a customer install launched with ReportSenderEmail
   *  empty, whose reports go to Slack only). INFO, and emitted ONCE per pass by
   *  deliverReports: this is the configuration working as described, not a failure, and the line
   *  exists so "no email this week" has something to search for. Carries `reason` only, never an
   *  account or a recipient. */
  reportEmailDisabled: "report_email_disabled",
  /** A delivered weekly digest had a resource identifier masked out of a priority's heading or
   *  rationale before sending (#251). INFO: this fires whenever the brief
   *  contract's title substitution fires, which is by design and is the common case, so a
   *  filter on it would be noise. Carries a CHANNEL and a COUNT only, never the token and never the
   *  field text: logging either would put the customer's resource id into the dashboard's own
   *  CloudWatch, which is the thing the masking prevents. */
  reportDeliveryRedaction: "report_delivery_redaction",
  /** A connected-account row exists but its ExternalId ciphertext could not be decrypted
   *  (bad KMS key state, or corrupted ciphertext), so listForTenantIds dropped it rather than
   *  failing the whole batch. Distinguishes "this row is inactive" from "this row exists but
   *  cannot be read" for support triage. */
  accountDecryptFailure: "account_decrypt_failure",
  /** runSweep itself threw. Everything after it in the route (the prunes, report prewarm and
   *  delivery) still runs, so this marks a degraded pass, not a dead one. */
  sweepFailure: "sweep_failure",
  /** The sweep probed rows but could not stamp `last_swept_at` on some of them (#183), so the
   *  work queue did not advance for those accounts. Emitted ONCE PER PASS with a count, not per
   *  row. This is the only signal that bounding has silently stopped working: a sweep that
   *  re-claims the same page forever still returns 200 and still finishes far inside its budget,
   *  so neither sweep_failure nor sweep_skipped fires. It matters across passes, not on one, since
   *  a single failed stamp costs one repeat probe and nothing else. */
  sweepStampFailure: "sweep_stamp_failure",
  /** A sweep job was skipped because the previous pass still held its lock (#183). ONE skip is
   *  the guard working: a pass ran long and the next one stood down instead of piling on.
   *  SUSTAINED skips mean passes are no longer finishing inside the cadence, so the fleet has
   *  outgrown one pass, or a job is wedged on a call with no timeout. Worth acting on a run of
   *  them, never on one. Carries which job was skipped, so the fast reconcile pass and the slow
   *  report chain are distinguishable. */
  sweepSkipped: "sweep_skipped",
  /** The 90-day auth_attempts prune failed, so the sign-in rate-limit log is not being aged out and
   *  the retention promise is slipping. */
  authAttemptsPruneFailure: "auth_attempts_prune_failure",
  /** The report prewarm + delivery chain FINISHED, carrying its counts (#336 follow-up). Info,
   *  and its ABSENCE is the signal. This is the one job
   *  that both holds a job lease and sends email: a hung SES call now ends at the watchdog (which
   *  emits `jobs_pass_failure`) and the lease expires, so the marker's absence is still the signal
   *  that a pass did not finish. `deliveryFailures` counts rejected lanes, which Promise.allSettled
   *  would otherwise swallow. Counts only. */
  reportPrewarmComplete: "report_prewarm_complete",
  /** A jobs invocation carried an operator's fault injection (scripts/lambda-jobs.ts), carrying the
   *  fault itself. Info: it is the audit trail that a jobs failure was injected, not real. A
   *  scheduled EventBridge tick can never produce one. */
  jobsFaultInjected: "jobs_fault_injected",
  /**
   * One background pass finished. Emitted on the resolve path ONLY, so it can never claim a pass
   * that threw or hung. Its ABSENCE is the signal: EventBridge FailedInvocations counts only an
   * invoke the Lambda target rejected, so an invocation that starts and then crashes, hangs or
   * times out is equally invisible to it. A filter that alarms on fewer than one of these per
   * window catches what that count cannot.
   */
  jobsPassComplete: "jobs_pass_complete",
  /**
   * One background pass failed as a whole: the process-level watchdog fired, or the orchestrator
   * itself threw. A single JOB failing emits its own marker (sweep_failure and friends) and does
   * NOT emit this.
   */
  jobsPassFailure: "jobs_pass_failure",
  /** One manual weekly-report Regenerate finished on the jobs Lambda (lib/jobs/brief-regenerate.ts),
   *  carrying `outcome` (regenerated | already_current | degraded | refused), `reason` when
   *  refused, and `durationMs`. Info: a degraded outcome is already covered by
   *  brief_degraded_stuck, and a refusal is a guard working. A scheduled pass never emits it, and
   *  the brief path never emits jobs_pass_complete, so a filter on pass completions is not fed by
   *  a Regenerate. The template's jobs heartbeat alarm is a different count: it sums the jobs
   *  function's Lambda Invocations, and a Regenerate is an async invoke of that function, so it
   *  counts toward the heartbeat like a scheduled tick. */
  briefRegenerateComplete: "brief_regenerate_complete",
  /** A manual Regenerate's brief path threw, hit its watchdog, or generated a brief it could not
   *  save (reason write_failed, #657). ensureReport turns every Bedrock failure into a degraded
   *  report, so a throw here is an access or code defect, and the only other witness is a person
   *  watching "Still generating" time out. Carries the account id, the reason and the error NAME,
   *  never its message. */
  briefRegenerateFailed: "brief_regenerate_failed",
  /** The scheduled prewarm generated an account's weekly brief and could not save it to the
   *  report archive (#657). Nothing can show or deliver a brief that exists only in memory, so
   *  lib/brief-save-backoff.ts holds the account off for a window instead of paying Bedrock
   *  again on every pass, and the Reports status strip says why there is no report. Logged at
   *  error, in the install's own log group, carrying the account id and the error NAME, never its
   *  message, which can name a customer bucket. The manual Regenerate reports the same failure as
   *  brief_regenerate_failed with reason write_failed. */
  briefArchiveWriteFailed: "brief_archive_write_failed",
  /**
   * The report prewarm and delivery chain threw as a whole.
   *
   * It closes a gap rather than restating one. The route caught this chain with a plain
   * `console.error("[sweep] prewarm/deliver failed", e)`. A metric filter matches structured
   * `{ $.opsEvent = "<name>" }` lines, so that console.error could be matched by nothing: the whole
   * weekly-report chain failing was invisible. Exactly the shape every marker here exists to
   * prevent: a failure logged only as free text cannot be matched, so anything that should be
   * counted needs a structured marker. Distinct from reportDeliveryFailure, which is
   * per-recipient.
   */
  reportChainFailure: "report_chain_failure",
  /** An audit row could not be written. The action it describes already happened, so this is the
   *  only signal that the record has a hole. */
  auditWriteFailed: "audit_write_failed",
  /** The retention prune failed to delete audit_events rows past the retention window. Distinct
   *  from auditWriteFailed on purpose: the log itself is intact here, nothing went unrecorded, and
   *  a failure means the OPPOSITE problem, retention is not being enforced and the append-only
   *  table will keep growing until a pass succeeds. Folding this into auditWriteFailed would make
   *  a filter on it ambiguous between "we lost a record" and "we are not enforcing retention" at
   *  exactly the moment someone reads it. */
  auditPruneFailure: "audit_prune_failure",
  /** A database pool reported a problem (serverless Phase 3, lib/tenancy/db.ts), `reason` says
   *  which. `client_error` (INFO): a pooled connection's socket died, now caught instead of crashing
   *  the process; carries `pool` (app | purge), `state` (idle: the pool discarded an unused
   *  connection and nothing failed; checked_out: a query was in flight on it and failed too, and
   *  its caller saw that), the error NAME and its `code`. `invalid_setting` (ERROR): DB_POOL_MAX or
   *  DB_POOL_IDLE_TIMEOUT_MS was not a valid integer and the default was used; carries the
   *  variable's NAME. A sustained run of `client_error` is the signal, never one. */
  dbPoolError: "db_pool_error",
  /** THE CATCH-ALL (#474). Every server-side error Next reports through `onRequestError`, which
   *  is every uncaught error on a Server Component, route handler or server action, including
   *  code nobody has instrumented and code nobody has written yet. Every other marker above is
   *  an allowlist entry: it fires only where someone thought in advance to place it, so an
   *  exception anywhere else produced no signal at all, and the only backstop was
   *  an error RATE. A page that reliably crashes for the 3% of traffic that visits it never
   *  tripped one.
   *
   *  Carries the error name, Next's `digest`, the matched route PATTERN (never the concrete URL,
   *  which holds account ids) and the first stack frame from our own code, location only. See
   *  lib/observability/unhandled.ts for why those three and nothing else. Deliberate application
   *  errors (Forbidden, NoAccessError) are logged at INFO and not counted as failures, so a filter
   *  on the error level does not fire on ordinary permission denials; Next's redirect/not-found
   *  control flow is dropped entirely. */
  unhandledServerError: "unhandled_server_error",
  /** The customer edition's /members could not read Cognito's user list (`ListUsers`), so nobody
   *  shows as "Waiting for sign-in" and no Resend is offered for this render; the page itself still
   *  renders (lib/people/cognito-admin.ts, app/(app)/members/page.tsx). INFO: a single missed
   *  render of a cosmetic status is not worth paging on. Carries only the error NAME. */
  membersLoginStatusUnavailable: "members_login_status_unavailable",
  /** The daily update check finished clean (lib/update-check/job.ts, check-in and updates spec 4.3): the
   *  regional release index was read and stored, or was left alone because the stack's
   *  CheckForUpdates is no (`index: "off"`, and only the accounts were read). INFO. Carries the run's outcome fields only
   *  (`index`, `error`, `accountsRead`), never an account id. Its ABSENCE over a few days is the
   *  signal that the check has stopped running, as with jobs_pass_complete. */
  updateCheckOk: "update_check_ok",
  /** An update check recorded an error (lib/update-check/client.ts's `error` is non-null): the index read
   *  timed out, was refused or answered something unexpected; an index arrived but was not accepted
   *  (`index:invalid`); or a write to the stored row failed (`store:<Name>`, or `store:conflict` for
   *  a write that lost a concurrent one, SQLSTATE 40001). INFO, because the job caught it and an
   *  install behind a firewall fails this way by design. Same fields as update_check_ok, with `error`
   *  naming the step and the error NAME (`index:http-503`, `index:timeout`). A failed read is tried
   *  again within the hour; a rejected index, or a failed clearing of the stored error, waits for
   *  the next day's check. A run of these over days is the signal, never one. */
  updateCheckFailed: "update_check_failed",
  /** The update check's JOB itself threw (lib/jobs/pass-live.ts's failureEvent for it, and Check
   *  now's log when its account refresh throws, with `via: "check-now"`). In practice that is the
   *  database or the KMS decrypt behind the connected-account list (`listForTenant`), or a defect.
   *  It is never a network problem, which update_check_failed covers, and never an unreachable
   *  account: a reader role that cannot be assumed makes that agent's version "unknown" and
   *  throws nothing. Carries the error NAME only. The pass goes on to its other jobs. The cadence
   *  marker still follows the check's own outcome, so while it is active the index is not
   *  downloaded again early: the next pass reads the account versions only, until that succeeds. */
  updateCheckFailure: "update_check_failure",
  /** Settings, Updates could not read the dashboard's own CloudFormation stack (lib/updates/load.ts,
   *  check-in and updates spec 4.7, "Progress and failures"): a `DescribeStacks` or
   *  `DescribeStackEvents` call threw, so step 1 shows its to-do steps (or the failure without its
   *  reason) instead of the stack's state. INFO: the page still renders, and while an update runs it
   *  re-reads every 15 seconds, so a run of these during one update is expected. Carries `command` and
   *  the error NAME only, never the stack id or the message. */
  updatesStackReadFailed: "updates_stack_read_failed",
  /** The update notice could not be made (components/update-notice.tsx, check-in and updates spec
   *  4.7, "The notice"): reading the stored release_check row or the active account list
   *  threw, so no notice shows on this render. INFO: the notice never throws into the
   *  layout, so every page still renders, and a database outage shows on the page itself. Carries the
   *  error NAME only, never its message. */
  updatesNoticeFailed: "updates_notice_failed",
  /** A page could not say something about Slack channels, so it left it out. `where: "overview"`
   *  (app/(app)/slack-notice.tsx): reading the channels or the account list threw, so no line shows.
   *  `where: "teardown"` (the account page): reading the channels threw, so the teardown panel says
   *  nothing about them. INFO: the rest of the page still renders. Carries `where` and the error
   *  NAME only, never its message. */
  slackNoticeFailed: "slack_notice_failed",
  /** A crash in the BROWSER, reported by the error boundaries via /api/client-error (#474).
   *  A hydration mismatch, a client-component null deref or a failed dynamic import showed the
   *  user "Something went wrong" and left no trace on our side at all.
   *
   *  INFO, and nothing should page on it. The endpoint is reachable without a session, because the
   *  login page can crash too, so anything alarmed on it would be an unauthenticated paging
   *  vector. The server-side catch-all above is the one to alarm on; this exists so a support
   *  conversation about a blank page has something to search for. Carries a bounded, sanitized
   *  error name plus Next's digest and the route pattern. */
  clientError: "client_error",
  /** A tool call on the MCP server finished. Info, one line a call: the tool, the person, the app,
   *  the account, how long it took and whether it was served, refused or failed. Ids and names
   *  only, never what the tool returned. */
  agentToolCall: "agent_tool_call",
  /** An AI agent's token was refused (malformed, expired, wrong audience or scope). Info, because
   *  anyone can send one. Carries the reason as jose's fixed `code`, never the token or any text it
   *  held. A request with no token writes nothing. */
  agentTokenRefused: "agent_token_refused",
  /** An AI agent's token was good, but the person behind it has no access to OpsyBots any more, as
   *  after Remove in Team. Info, because that is the removal working. Carries the login's Cognito id
   *  and the app's client id only: the person may have no user row left to name. */
  agentLoginRefused: "agent_login_refused",
  /** The MCP package refused a signed-in app's request as badly formed. Info, because the mistake is
   *  the app's. Carries the error's fixed name or code only, never what was sent. Some refused
   *  requests are only answered, so the absence of a line does not mean nothing was refused. */
  agentRequestRefused: "agent_request_refused",
  /** OpsyBots failed to serve an AI agent. Error, because it is never the caller's mistake. Carries
   *  the tool and the error's fixed name or code only. `tool` is null when the failure was outside a tool, such as a key set, a
   *  login or a request that could not be read, or a fault in the server itself. */
  agentToolFailed: "agent_tool_failed",
  /** Settings, Agent access could not read the Ops Agent client's secret for an admin, so that box
   *  asks them to reload. INFO: the rest of the page still renders. Carries the error NAME only. */
  opsAgentSecretUnreadable: "ops_agent_secret_unreadable",
} as const;

/**
 * Cognito/user error names that are EXPECTED (a wrong password, a bad code, a duplicate email)
 * and must NOT be counted as system failures. Without this filter a "login failures" alarm would
 * fire on every mistyped password, which is user behavior, not a broken product.
 */
const EXPECTED_USER_ERRORS = new Set([
  "NotAuthorizedException",
  "UserNotFoundException",
  "UserNotConfirmedException",
  "CodeMismatchException",
  "ExpiredCodeException",
  "PasswordResetRequiredException",
  "UsernameExistsException",
  "InvalidPasswordException",
  "LimitExceededException",
  "TooManyRequestsException",
  // A wrong code at MFA enrollment (VerifySoftwareToken). Also what lets that message reach the
  // MFA setup page (lib/auth/user-facing-error.ts, #653).
  "EnableSoftwareTokenMFAException",
  // Not Cognito's: lib/auth/user-facing-error.ts's error for a message the dashboard wrote for the
  // person at the form (a session with no token, a code that did not verify).
  "UserFacingError",
]);

function errorName(err: unknown): string | undefined {
  if (err && typeof err === "object" && "name" in err) {
    const name = (err as { name: unknown }).name;
    if (typeof name === "string" && name) return name;
  }
  return undefined;
}

function errorMessage(err: unknown): string {
  if (err && typeof err === "object" && "message" in err) {
    const message = (err as { message: unknown }).message;
    if (typeof message === "string") return message;
  }
  return "";
}

/** True when `err` is an expected end-user error (wrong password, bad code, dup email, throttle). */
export function isExpectedUserError(err: unknown): boolean {
  const name = errorName(err);
  if (name === undefined || !EXPECTED_USER_ERRORS.has(name)) return false;
  // Cognito also answers NotAuthorizedException when the app client's SECRET is wrong or missing
  // ("Unable to verify secret hash for client <id>", "Client <id> is configured for secret but
  // secret was not received"). That is a deployment fault, not a user's mistake: it must be
  // counted, and its text, which names the app client, must not reach a page (#653).
  return !(name === "NotAuthorizedException" && /secret/i.test(errorMessage(err)));
}

function emit(event: string, level: "error" | "info", detail?: Record<string, unknown>): void {
  let line: string;
  try {
    line = JSON.stringify({ opsEvent: event, level, ...detail });
  } catch {
    line = JSON.stringify({ opsEvent: event, level });
  }
  // NOT console.error, and this is load-bearing rather than stylistic.
  //
  // Lambda's Node runtime wraps every console method. Under the default Text log format it
  // prefixes the line with a timestamp, request id and level, so the log event stops being
  // valid JSON and every `{ $.opsEvent = "..." }` metric filter silently stops matching. Under
  // the JSON format it escapes the payload into a string field, which no filter can read either.
  // A RAW stream write is passed through verbatim, so this one line produces the log event exactly
  // as written, in the web function, the jobs function and a local script alike, and every filter
  // keeps working unchanged.
  //
  // Verified live 2026-09-21 on a throwaway Lambda; see the Phase 2 spec section 4.1, P2 and P3,
  // where a filter carrying the literal production pattern was proven to increment.
  //
  // Stays on stderr, where markers have always gone. This is a mechanism change, not a routing
  // change.
  process.stderr.write(line + "\n");
}

/** Emit one structured marker line. Use for unconditional system failures (e.g. a webhook throw). */
export function logOpsError(event: string, detail?: Record<string, unknown>): void {
  emit(event, "error", detail);
}

/**
 * Emit one structured marker at INFO level. For auditing an action the app took successfully,
 * as opposed to a failure.
 *
 * LEVEL IS NOT THE ALARM SWITCH. A metric filter on `{ $.opsEvent = "…" }` alone never reads
 * `level`, so an info marker is alarmable: `sweep_skipped` (#183) is info because a single skip is
 * the overlap guard working correctly, yet a RUN of them within an hour is a real signal. Level
 * says "is this individual occurrence a failure"; an alarm's threshold and period say "when do we
 * care".
 */
export function logOpsInfo(event: string, detail?: Record<string, unknown>): void {
  emit(event, "info", detail);
}

/**
 * Emit a system-failure marker for `event`, UNLESS `err` is an expected user error. Returns
 * whether a marker was emitted, so callers/tests can assert the classification. Logs only the
 * error name (never the message), plus any non-PII `detail` the caller supplies.
 */
export function logSystemError(
  event: string,
  err: unknown,
  detail?: Record<string, unknown>,
): boolean {
  if (isExpectedUserError(err)) return false;
  logOpsError(event, { ...detail, error: errorName(err) ?? "unknown" });
  return true;
}
