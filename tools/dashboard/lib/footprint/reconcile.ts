// SPDX-License-Identifier: Apache-2.0
/**
 * Declared (from our own template) reconciled against observed (what the reader role can see).
 *
 * The "not-verifiable" state is load-bearing and must not be softened into a tick. Saying "we
 * hold no permission to confirm this" is what makes the other ticks mean something, and it is
 * the honest description of a reader role that deliberately cannot read IAM or logs.
 */
import type { GeneratedResource } from "./template.generated";
import { resolveExpression, type ResolveVars } from "./resolve";

export type RowState = "verified" | "not-verifiable" | "missing" | "unexpected";

/**
 * What we established about one agent's schedule.
 *
 * `"none"` is the only value that permits a missing verdict on that agent's declared rule, and it
 * means the listing RAN and came back without an enabled rule. `"unknown"` covers both "the
 * listing threw" and "we never made one", which are the same thing to a page that must not report
 * absence on the strength of a read it could not make.
 */
export type AgentScheduleState = "scheduled" | "none" | "unknown";

/** An agent we hold no entry for is one we made no read for, so the answer is `"unknown"`. */
export function agentScheduleState(obs: Observed, agentId: string): AgentScheduleState {
  return Object.hasOwn(obs.agentScheduleStates, agentId)
    ? (obs.agentScheduleStates[agentId] ?? "unknown")
    : "unknown";
}

export interface DeclaredRow {
  logicalId: string;
  type: string;
  displayName: string;
  nameResolved: boolean;
  agentId: string | null;
}

/**
 * What we actually saw, plus, for each observable kind, whether the read that would have seen it
 * RAN AND SUCCEEDED. The second half is the load-bearing one and the reason these flags are not
 * derivable from the lists beside them: an empty list means "nothing there" only when the listing
 * behind it worked. Every one of these booleans exists so that a read we never made, or made and
 * lost, cannot be rendered as a resource the customer no longer has.
 */
export interface Observed {
  /** Function names under the prefix, from lambda:ListFunctions. */
  functionNames: string[];
  /** The lambda:ListFunctions call SUCCEEDED. When false, `functionNames` is empty because we
   *  could not look, not because the account is empty, and no function row may read missing. */
  functionsListed: boolean;
  /** Role names referenced by observed functions' Configuration.Role. */
  referencedRoleNames: string[];
  /** EventBridge rule names under the prefix, from events:ListRules. */
  ruleNames: string[];
  /** At least one events:ListRules call RAN and succeeded. False also covers "we never made
   *  one", which is the live case: the rule listings are per discovered agent, so an account
   *  with no discovered agents lists no rules at all, and an empty `ruleNames` there is not
   *  evidence that the schedules are gone. */
  rulesListed: boolean;
  /**
   * Per agent, whether we established that it has a schedule. Deliberately NOT derived from
   * `ruleNames`: this says "this agent has a schedule", where `ruleNames` says "these exact names
   * exist", and the whole point of the gate is the case where those two disagree.
   *
   * A tri-state rather than a list of scheduled ids, because the unit of evidence here is the
   * AGENT and the third case is the one that gets forgotten. `rulesListed` is ORed across every
   * agent, so a list could only say "scheduled" or "not in the list", and an agent whose own
   * listing threw landed in the second bucket beside agents we genuinely listed and found nothing
   * for. Its declared rule then read `missing` on a stack-confirmed account purely because a read
   * failed. An agent with no entry at all is "unknown" too: we made no read for it.
   */
  agentScheduleStates: Record<string, AgentScheduleState>;
  /** The findings bucket LISTED SUCCESSFULLY. Not "returned rows": a newly connected account
   *  with no runs yet has a perfectly healthy bucket and an empty listing. */
  bucketReadable: boolean;
  /** A read made WITH THE READER ROLE succeeded, so the AssumeRole behind this page's
   *  credentials demonstrably worked. Narrower than `anyReadSucceeded` on purpose: the manager
   *  probe assumes a different role and says nothing about this one. The page rendering is NOT
   *  evidence: `contextForAccount` builds a lazy credential provider, so the AssumeRole happens
   *  on the first SDK call and every SDK call on this page is wrapped in a catch. */
  readerRoleAssumed: boolean;
  /** At least one AWS read succeeded. When false we observed nothing at all, so no row may be
   *  called missing: absence of evidence is not evidence of absence, and this page must never
   *  report a resource as deleted on the strength of a failed read. */
  anyReadSucceeded: boolean;
  /** The manager role could be assumed. False also covers "does not exist" and "we could not
   *  look", so it can only ever promote to verified, never demote to missing. */
  managerAssumable: boolean;
}

export interface FootprintRow extends DeclaredRow {
  state: RowState;
  /**
   * Why the state is what it is. No longer rendered anywhere: the page shows a purpose per row and
   * `buildException` composes its own sentences for the one notice that remains. It is the model's
   * provenance for this verdict, the input the exception notice is built FROM, and what a test
   * reads to prove a gate did the work rather than the fixture. Keep it explaining: a reason that
   * degenerates into a label takes the ability to tell those verdicts apart with it.
   */
  reason: string;
}

const READER_ROLE = "ConnectAccountRole";
const MANAGER_ROLE = "ManagerRole";

const UNOBSERVABLE: Record<string, string> = {
  "AWS::Logs::LogGroup":
    "Declared by the stack. We hold no permission to read log groups, so we cannot confirm it.",
  "AWS::Lambda::EventInvokeConfig":
    "Declared by the stack. We hold no permission to read a function's invoke config, so we cannot confirm it.",
  "AWS::Lambda::Permission":
    "Declared by the stack. We hold no permission to read a function's resource policy, so we cannot confirm it.",
  "AWS::KMS::Key":
    "Declared by the stack. Confirming it would need a KMS client the dashboard does not carry, so we cannot confirm it.",
  "AWS::KMS::Alias":
    "Declared by the stack. Confirming it would need a KMS client the dashboard does not carry, so we cannot confirm it.",
  "AWS::SNS::Topic":
    "Declared by the stack. We hold no permission to read SNS, so we cannot confirm it.",
  "AWS::SNS::TopicPolicy":
    "Declared by the stack. We hold no permission to read SNS, so we cannot confirm it.",
  "AWS::Lambda::CodeSigningConfig":
    "Declared by the current template. A stack from an earlier release does not have it until the stack is updated, and we hold no permission to read code-signing configs, so we cannot confirm it.",
};

/** The findings key has no name property in the template, so name it by its alias, which is the
 *  one truthful identifier we can build. Its ARN ends in a generated key id we cannot know. */
function displayNameFor(r: GeneratedResource, vars: ResolveVars): { name: string; resolved: boolean } {
  if (r.type === "AWS::KMS::Key") {
    // Named via its alias because the key's own ARN ends in a generated id we cannot know. Worded
    // so it does not render identically to the alias row directly beside it.
    return { name: `The key behind alias/${vars.resourcePrefix}-agent-findings`, resolved: true };
  }
  if (!r.nameExpression) return { name: r.logicalId, resolved: false };
  const out = resolveExpression(r.nameExpression, vars);
  return out.kind === "resolved"
    ? { name: out.value, resolved: true }
    : { name: out.expression, resolved: false };
}

export function declaredRows(
  resources: GeneratedResource[],
  enabledAgents: string[] | null,
  vars: ResolveVars,
): DeclaredRow[] {
  return resources
    .filter((r) => r.kind === "standing")
    // A null enabledAgents means the control plane does not know which agents are deployed. Keep
    // every row: understating a footprint is the wrong failure direction for an audit page.
    .filter((r) => !r.agentId || !enabledAgents || enabledAgents.includes(r.agentId))
    .map((r) => {
      const { name, resolved } = displayNameFor(r, vars);
      return {
        logicalId: r.logicalId,
        type: r.type,
        displayName: name,
        nameResolved: resolved,
        agentId: r.agentId,
      };
    });
}

/**
 * Why a row that did not match is not reported as absent.
 *
 * `connected_accounts.stack_name` is set in exactly one place, the CloudFormation connect flow, so
 * a non-null value is positive evidence that a stack governs this account and its declared names
 * are the real ones. Null means we do not know what deployed it. This deliberately does not GUESS
 * the deployment track: it uses a fact the product already writes, and it fails closed.
 */
const NO_STACK_REASON =
  "Not found under this name. Your connection record does not name a CloudFormation stack for this account, so we cannot tell whether it is absent or simply named differently.";

export interface ReconcileOptions {
  /**
   * A CloudFormation stack is known to govern this account. Defaults to FALSE, which is the safe
   * direction: a caller that has not thought about this gets "cannot confirm" rather than a red
   * "not found" on a customer's healthy account.
   */
  stackConfirmed?: boolean;
}

function stateFor(
  row: DeclaredRow,
  obs: Observed,
  opts: ReconcileOptions,
): { state: RowState; reason: string } {
  // Object.hasOwn rather than a bare lookup, for the same reason resolve.ts uses it: a bracket
  // lookup on an object literal walks the prototype chain.
  const unobservable = Object.hasOwn(UNOBSERVABLE, row.type) ? UNOBSERVABLE[row.type] : undefined;
  if (unobservable) return { state: "not-verifiable", reason: unobservable };

  // The reader role is confirmed by a read that actually went through on it, never by the page
  // having rendered: `contextForAccount` builds a LAZY credential provider, so the AssumeRole
  // fires on the first SDK call, and every SDK call this page makes is inside a catch. A page on
  // a revoked-role account renders perfectly well with zero successful AWS calls, and the old
  // wording asserted confirmation exactly there.
  //
  // This still sits ABOVE the anyReadSucceeded gate: one successful reader read is proof of the
  // assume even if every other read failed afterward, and the likelier story then is a permissions
  // change on some OTHER API rather than this assume-role having stopped working.
  if (row.type === "AWS::IAM::Role" && row.logicalId === READER_ROLE) {
    return obs.readerRoleAssumed
      ? { state: "verified", reason: "Confirmed: this page read your account by assuming it." }
      : {
          state: "not-verifiable",
          reason:
            "Declared by the stack. Every read we attempted with it failed, so we cannot tell whether the role is gone or something else revoked our access.",
        };
  }

  // An unresolved name (the raw ${...} template expression) cannot be matched against anything we
  // observed, a hit or a miss against it would be coincidence, not evidence. This has to run before
  // every observable comparison below, or an unresolved row could report a false missing while its
  // real name, seen in the account, separately reports a false unexpected.
  if (!row.nameResolved) {
    return {
      state: "not-verifiable",
      reason:
        "We could not determine this resource's name from the template, so we cannot look for it.",
    };
  }

  // Nothing was read, so nothing can be asserted. The reader role being unusable is a fact about
  // our access, not about the customer's resources.
  if (!obs.anyReadSucceeded) {
    return {
      state: "not-verifiable",
      reason: "Declared by the stack. We could not read this account, so we cannot confirm it.",
    };
  }

  if (row.type === "AWS::IAM::Role") {
    if (row.logicalId === MANAGER_ROLE) {
      return obs.managerAssumable
        ? { state: "verified", reason: "Confirmed by assuming it." }
        : {
            state: "not-verifiable",
            reason:
              "We could not assume it. That may mean it is absent, or that its trust policy has changed, so we do not claim either.",
          };
    }
    return obs.referencedRoleNames.includes(row.displayName)
      ? { state: "verified", reason: "Confirmed by reference: a deployed function runs as it." }
      : {
          state: "not-verifiable",
          reason:
            "Declared by the stack. We hold no permission to read IAM, and no deployed function referenced it, so we cannot confirm it.",
        };
  }

  if (row.type === "AWS::Lambda::Function") {
    if (obs.functionNames.includes(row.displayName)) {
      return { state: "verified", reason: "Observed in the account." };
    }
    if (!obs.functionsListed) {
      return {
        state: "not-verifiable",
        reason:
          "Declared by the stack. We could not list this account's functions, so we cannot confirm it.",
      };
    }
    if (!opts.stackConfirmed) return { state: "not-verifiable", reason: NO_STACK_REASON };
    return { state: "missing", reason: "Declared by the stack, but not found in the account." };
  }

  if (row.type === "AWS::Events::Rule") {
    if (obs.ruleNames.includes(row.displayName)) {
      return { state: "verified", reason: "Observed in the account." };
    }
    // The rule listings run per agent, under each agent's own name prefix, so a rule that belongs
    // to no agent (the findings key deletion alert) is never listed, and its absence from them is
    // not evidence. Without this it fell through to a false "missing" on every confirmed stack.
    if (row.agentId === null) {
      return {
        state: "not-verifiable",
        reason:
          "Declared by the stack. We list only the agents' schedules, so we cannot confirm it.",
      };
    }
    // A rule listing that never ran is not a listing that came back empty. With no discovered
    // agents nothing lists rules, and reporting every schedule missing on that basis is the
    // page's worst false positive: it tells a customer who has just connected that the stack they
    // applied minutes ago is not there.
    if (!obs.rulesListed) {
      return {
        state: "not-verifiable",
        reason:
          "Declared by the stack. We did not list this account's schedules, so we cannot confirm it.",
      };
    }
    // Per AGENT, because `rulesListed` above is ORed across every agent and so cannot speak for
    // this one. Only "none" (the listing ran and came back with no enabled rule) falls through to
    // a missing verdict.
    if (row.agentId !== null) {
      const scheduleState = agentScheduleState(obs, row.agentId);
      // A declared name that does not match while the agent IS on a schedule we can see is a
      // naming difference, not an absence. Terraform names its rules `<prefix>-<agent>-<region>`
      // where the template names them `<prefix>-<agent>-weekly`, and calling that missing
      // contradicts the Fleet page, which reports the same agent scanning on the same render.
      if (scheduleState === "scheduled") {
        return {
          state: "not-verifiable",
          reason:
            "This agent is on a schedule we can see, under a different rule name than the stack declares, so we do not claim its schedule is missing.",
        };
      }
      if (scheduleState === "unknown") {
        return {
          state: "not-verifiable",
          reason:
            "Declared by the stack. We could not list this agent's schedules, so we cannot tell whether this rule is absent or simply named differently.",
        };
      }
    }

    if (!opts.stackConfirmed) return { state: "not-verifiable", reason: NO_STACK_REASON };
    return { state: "missing", reason: "Declared by the stack, but not found in the account." };
  }

  if (row.type === "AWS::S3::Bucket") {
    return obs.bucketReadable
      ? { state: "verified", reason: "Observed: it listed successfully." }
      : {
          state: "not-verifiable",
          reason:
            "Declared by the stack. We could not list it, so we cannot tell whether it is gone or our access to it is.",
        };
  }

  return {
    state: "not-verifiable",
    reason: "Declared by the stack. This resource type is not one we can observe.",
  };
}

export function reconcile(
  declared: DeclaredRow[],
  obs: Observed,
  // Every display name the template CAN declare, ignoring the enabledAgents filter that produced
  // `declared`. Needed to tell "genuinely undeclared" apart from "declared, but filtered out
  // because the control plane's enabledAgents belief is stale, or a customer's own stack update
  // has not been read yet". Collapsing that distinction would report the customer's OWN declared
  // resource as an unexpected addition planted by their vendor, which is the exact alarming false
  // positive this module exists to prevent.
  allDeclaredNames: readonly string[],
  opts: ReconcileOptions = {},
): FootprintRow[] {
  const rows: FootprintRow[] = declared.map((row) => ({ ...row, ...stateFor(row, obs, opts) }));

  const declaredNames = new Set(declared.map((r) => r.displayName));
  const allNames = new Set(allDeclaredNames);
  for (const name of obs.functionNames) {
    if (declaredNames.has(name)) continue;
    if (allNames.has(name)) {
      rows.push({
        logicalId: name,
        type: "AWS::Lambda::Function",
        displayName: name,
        nameResolved: true,
        agentId: null,
        state: "verified",
        reason:
          "Observed in the account. Your connection record does not list this agent as deployed, so it may have been added by a stack update we have not read yet.",
      });
      continue;
    }
    rows.push({
      logicalId: name,
      type: "AWS::Lambda::Function",
      displayName: name,
      nameResolved: true,
      agentId: null,
      state: "unexpected",
      reason: "Found under your OpsyBots prefix but not declared by the stack.",
    });
  }
  return rows;
}
