# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from opsybots_agents.own_resources import OwnResources
from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..severity import LAMBDA_NO_FAILURE_HANDLING, OPSYBOTS_OWN, SQS_NO_DLQ
from ._common import _candidate, signals_for

_DLQ_NAME_HINTS = ("-dlq", "_dlq", "-dead-letter", "-deadletter", "dead-letter")

# Service principals that invoke Lambda ASYNCHRONOUSLY (InvocationType=Event). A DeadLetterConfig
# or an on-failure destination only ever catches an async failure, so these are the invokers that
# make the missing-failure-handling finding mean anything.
#
# **Deliberately conservative, and the direction matters.** A service missing from this set leaves
# its functions classified UNKNOWN, and unknown never raises severity, so an omission is safe. The
# damaging error is the other direction: naming a SYNCHRONOUS invoker here would assert a gap that
# does not exist and inflate the finding. So `apigateway`, `elasticloadbalancing`, `cognito-idp`
# and `lexv2` are absent on purpose (all sync), as is EventBridge Scheduler, whose Lambda target
# invocation type is not reliably async.
#
# SES is absent for the same reason, and it used to be here. A receipt rule's LambdaAction carries
# its own InvocationType: `Event` by default, but `RequestResponse` is a real console option AWS
# documents for making a mail-flow decision. The resource policy names only the service principal,
# so the scanner cannot tell the two apart, and a RequestResponse failure returns synchronously
# and never reaches a DLQ or destination at all.
_ASYNC_INVOKER_SERVICES = frozenset(
    {
        "s3.amazonaws.com",  # bucket event notifications
        "sns.amazonaws.com",  # topic subscriptions
        "events.amazonaws.com",  # EventBridge rules
        "logs.amazonaws.com",  # CloudWatch Logs subscription filters
        "config.amazonaws.com",  # custom Config rules
        "codecommit.amazonaws.com",  # repository triggers
        "iot.amazonaws.com",  # topic rules
        "cloudformation.amazonaws.com",  # custom resources
    }
)


def _async_invokers(policy_json: str) -> list[str]:
    """Async-invoking service principals named in a function's resource policy.

    Reads `Principal.Service` ONLY. An `AWS` principal (a role or account) says nothing about
    invocation type: the same role can call Invoke with RequestResponse or with Event, and
    nothing in the policy distinguishes them. Counting those would turn "somebody may invoke
    this" into "this is async-invoked", which is the false-confirm the set above avoids.
    """
    try:
        doc = json.loads(policy_json)
    except (TypeError, ValueError):
        return []  # unparseable policy is UNKNOWN, like no policy at all
    found: set[str] = set()
    for statement in doc.get("Statement") or []:
        principal = statement.get("Principal")
        if not isinstance(principal, dict):
            continue
        service = principal.get("Service")
        services = [service] if isinstance(service, str) else list(service or [])
        found.update(s for s in services if s in _ASYNC_INVOKER_SERVICES)
    return sorted(found)


def _resource_policy(lambda_client, name: str) -> str:
    """The function's resource policy, or "" when it cannot be read.

    "" means UNKNOWN and never "no async invoker". Three ways to get there and all are genuinely
    unknown: a function with no resource policy at all (the common case, 39 of 68 in a live account), a
    permission this deployment's role predates, and an explicit Deny. In particular an IAM
    principal in the SAME account can invoke asynchronously off identity-based permissions with
    no resource policy whatsoever, so absence is not evidence of a synchronous function.
    """
    try:
        return lambda_client.get_policy(FunctionName=name).get("Policy", "")
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
            return ""  # no resource policy attached
        if skip_if_refused(e, "lambda:GetPolicy"):
            # A customer whose stack predates the lambda:GetPolicy grant. The refusal is recorded
            # so the check reads "not verified", and the finding fails SOFT: the finding
            # still reports every function, it just cannot confirm which are async, which is
            # exactly the pre-#322 behaviour. Raising here would lose the whole scanner over a
            # permission gap and report zero findings for every other check it runs.
            return ""
        raise  # throttling / genuine API failure: per-scanner error (partial run)


def _queue_name(url: str) -> str:
    return url.rstrip("/").rsplit("/", 1)[-1]


def scan_sqs_dlq(region: str, sqs) -> list[Finding]:
    """SQS queues with no redrive policy (no dead-letter queue). DLQ-named queues are skipped."""
    urls = [
        u
        for page in sqs.get_paginator("list_queues").paginate()
        for u in page.get("QueueUrls", []) or []
    ]
    missing: list[str] = []
    for url in urls:
        name = _queue_name(url)
        if any(h in name.lower() for h in _DLQ_NAME_HINTS):
            continue  # a queue that IS a DLQ should not itself have one
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["RedrivePolicy"]).get(
            "Attributes", {}
        )
        if not attrs.get("RedrivePolicy"):
            missing.append(name)
    if not missing:
        return []
    return [
        _candidate(
            finding_id=f"rel-sqs-no-dlq-{region}",
            severity_str=SQS_NO_DLQ.severity(len(missing)),
            title=f"{len(missing)} SQS queue(s) with no dead-letter queue in {region}",
            description=(
                f"{len(missing)} SQS queue(s) in {region} have no redrive policy. A message that "
                "repeatedly fails processing is retried until it expires and is then silently lost, "
                "with no DLQ to inspect."
            ),
            resource_type="aws:sqs:queue",
            resource_ids=missing,
            region=region,
            evidence_query="sqs.get_queue_attributes filter RedrivePolicy missing (excluding *-dlq)",
            evidence_raw=missing,
            rec_summary=(
                "Attach a dead-letter queue with a maxReceiveCount redrive policy so poison "
                "messages are captured instead of lost."
            ),
            tags=["sqs", "dead-letter", "fault-tolerance"],
            metadata=SQS_NO_DLQ.with_ceiling(signals_for(missing)),
        )
    ]


def _own_functions_finding(region: str, own: list[dict], agents: bool) -> list[Finding]:
    """`agents` is whether any of them belongs to the agents, not the dashboard: the two stacks can
    be in different regions, and only the agents' functions run scans."""
    if not own:
        return []
    names = [m["function"] for m in own]
    return [
        _candidate(
            finding_id=f"rel-lambda-no-failure-handling-opsybots-{region}",
            severity_str=OPSYBOTS_OWN.severity(len(own)),
            title=(
                f"{len(own)} of OpsyBots' own Lambda functions "
                f"{'has' if len(own) == 1 else 'have'} no failure handling in {region}"
            ),
            description=(
                "OpsyBots created these functions. When one fails, the error is in the function's log."
                + (
                    " A failed scan is not tried again, because each run pays for an AI review. "
                    "The agent runs again at its next scheduled time."
                    if agents
                    else ""
                )
            ),
            resource_type="aws:lambda:function",
            resource_ids=names,
            region=region,
            evidence_query="lambda.list_functions, OpsyBots' own functions",
            evidence_raw=own,
            rec_summary=(
                "No change needed. If an agent's results look out of date, open it from the "
                "Fleet page and choose Run now."
                if agents
                else "No change needed."
            ),
            action_type="informational",
            tags=["lambda", "opsybots", "info"],
            metadata=OPSYBOTS_OWN.with_ceiling({}),
        )
    ]


def scan_lambda_dlq(
    region: str, lambda_client, own: OwnResources = OwnResources()
) -> list[Finding]:
    """Lambda functions with neither a DeadLetterConfig nor an on-failure destination."""
    fns: list[dict] = []
    for page in lambda_client.get_paginator("list_functions").paginate():
        fns.extend(page.get("Functions", []))
    missing: list[dict] = []
    for fn in fns:
        name = fn["FunctionName"]
        if fn.get("DeadLetterConfig", {}).get("TargetArn"):
            continue
        try:
            cfg = lambda_client.get_function_event_invoke_config(FunctionName=name)
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                raise
            cfg = {}
        on_failure = cfg.get("DestinationConfig", {}).get("OnFailure", {}).get("Destination")
        if not on_failure:
            missing.append(
                {
                    "function": name,
                    "async_invokers": _async_invokers(_resource_policy(lambda_client, name)),
                }
            )
    ours = [m for m in missing if own.named(m["function"])]
    own_findings = _own_functions_finding(
        region, ours, agents=any(own.agents_name(m["function"]) for m in ours)
    )
    missing = [m for m in missing if not own.named(m["function"])]
    if not missing:
        return own_findings
    names = [m["function"] for m in missing]
    # The partition that gives this finding a severity. Every function stays in the list, because
    # the operator should still triage them, but only the confirmed-async ones are evidence that
    # anything is actually being dropped.
    confirmed = [m for m in missing if m["async_invokers"]]
    unknown = len(missing) - len(confirmed)
    return [
        _candidate(
            finding_id=f"rel-lambda-no-failure-handling-{region}",
            # The CONFIRMED count, never len(missing): see LAMBDA_NO_FAILURE_HANDLING.
            severity_str=LAMBDA_NO_FAILURE_HANDLING.severity(len(confirmed), acute=bool(confirmed)),
            title=(
                f"{len(missing)} Lambda function(s) with no failure handling in {region} "
                f"({len(confirmed)} confirmed async-invoked)"
            ),
            description=(
                f"{len(missing)} Lambda function(s) in {region} have neither a dead-letter "
                "target nor an on-failure destination, so an async invocation that keeps failing "
                f"is dropped after retries with no capture. {len(confirmed)} of them are "
                "confirmed async-invoked from their resource policy and are the real gaps; the "
                f"other {unknown} may be invoked synchronously, for which this check does not "
                "apply, or asynchronously by an IAM principal that needs no resource policy."
            ),
            resource_type="aws:lambda:function",
            resource_ids=names,
            region=region,
            evidence_query=(
                "lambda.list_functions minus DeadLetterConfig minus event-invoke OnFailure "
                "destination, partitioned by lambda.get_policy async service principals"
            ),
            evidence_raw=missing,
            rec_summary=(
                "Configure an on-failure destination (put-function-event-invoke-config) or a DLQ "
                "on the confirmed async-invoked functions first; the rest need triage for whether "
                "they are invoked asynchronously at all."
            ),
            tags=["lambda", "dead-letter", "fault-tolerance"],
            metadata=LAMBDA_NO_FAILURE_HANDLING.with_ceiling(signals_for(names)),
        ),
        *own_findings,
    ]
