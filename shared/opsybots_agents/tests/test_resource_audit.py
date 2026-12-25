# SPDX-License-Identifier: Apache-2.0
"""resource.ids must name resources of the type the finding declares (#297 item 2).

sunset-scanner shipped AWS Health EVENT ARNs as the Affected list on findings typed as the
underlying service's resource, so a customer got identifiers for AWS's notification objects
rather than the things to change. Fixed for sunset alone in #293.

Two halves are covered here: the rule itself, and the fact that it actually RUNS. The second
matters because a perfectly-tested helper that nothing calls is a shape this repo has already
shipped once.
"""

from datetime import UTC, datetime

from opsybots_agents.headline_audit import sample_finding
from opsybots_agents.resource_audit import audit_resource_ids
from opsybots_agents.schema import (
    AgentRun,
    Evidence,
    Finding,
    Recommendation,
    Resource,
    RunMetrics,
    RunSummary,
    Scope,
    SeverityCounts,
)

HEALTH_EVENT_ARN = "arn:aws:health:us-east-1::event/LAMBDA/AWS_LAMBDA_PLANNED_LIFECYCLE_EVENT/x"


def _f(resource_type, ids):
    return Finding(
        finding_id="f-1",
        severity="high",
        title="t",
        description="d",
        resource=Resource(type=resource_type, ids=list(ids), region="us-east-1"),
        evidence=Evidence(query="q"),
        recommendation=Recommendation(summary="s", confidence="high", action_type="manual_review"),
    )


# --- the rule ----------------------------------------------------------------------------------


def test_the_exact_sunset_defect_is_caught():
    findings = [_f("aws:lambda:function", [HEALTH_EVENT_ARN])]

    assert audit_resource_ids(findings) == {"resource-ids-foreign-service": 1}


def test_an_arn_of_the_declared_service_is_clean():
    findings = [_f("aws:lambda:function", ["arn:aws:lambda:us-east-1:1:function:checkout"])]

    assert audit_resource_ids(findings) == {}


def test_a_health_finding_carrying_health_event_arns_is_clean():
    """#293's fix was to make the TYPE honest rather than to stop shipping the ARNs. An account
    notice really is about the event, so `aws:health:event` holding event ARNs is correct and
    must not be re-flagged."""
    findings = [_f("aws:health:event", [HEALTH_EVENT_ARN])]

    assert audit_resource_ids(findings) == {}


def test_non_arn_ids_are_never_judged():
    """Function names, bucket names, control ids and `service/<cluster>/<name>` carry no service
    to compare, and are the normal case across the fleet."""
    findings = [
        _f("aws:lambda:function", ["checkout", "billing"]),
        _f("aws:ecs:service", ["service/prod/api"]),
        _f("aws:securityhub:control", ["IAM.1", "S3.8"]),
        _f("aws:s3:bucket", ["my-bucket"]),
    ]

    assert audit_resource_ids(findings) == {}


def test_drift_watchers_heterogeneous_type_is_skipped():
    """`aws:drift:resource` holds ARNs from every service in the account, which is the entire
    point of the agent. Flagging it would fire on every drift run forever."""
    findings = [
        _f(
            "aws:drift:resource",
            [
                "arn:aws:ec2:us-east-1:1:instance/i-1",
                "arn:aws:s3:::bucket",
                "arn:aws:lambda:us-east-1:1:function:fn",
            ],
        )
    ]

    assert audit_resource_ids(findings) == {}


def test_meta_and_coverage_roll_ups_are_skipped():
    findings = [
        _f("aws:meta:region", ["arn:aws:ec2:us-east-1:1:instance/i-1"]),
        _f("aws:coverage:gap", ["arn:aws:sqs:us-east-1:1:queue"]),
        _f("aws:threat-scanner:coverage", ["arn:aws:inspector2:us-east-1:1:finding/x"]),
        _f("aws:compute-optimizer:ec2-instance", ["arn:aws:ec2:us-east-1:1:instance/i-1"]),
    ]

    assert audit_resource_ids(findings) == {}


def test_conventional_arn_spellings_are_not_reported():
    """AWS spells several ARNs differently from the type this fleet declares. These are naming
    conventions, not mislabelled findings, and reporting them would be noise that trains people
    to ignore the rule."""
    findings = [
        _f(
            "aws:elasticloadbalancingv2:loadbalancer",
            ["arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/app/lb/x"],
        ),
        _f("aws:opensearch:domain", ["arn:aws:es:us-east-1:1:domain/logs"]),
        _f("aws:accessanalyzer:role", ["arn:aws:access-analyzer:us-east-1:1:analyzer/a"]),
    ]

    assert audit_resource_ids(findings) == {}


def test_a_gov_or_china_partition_arn_parses_the_same_way():
    clean = _f("aws:lambda:function", ["arn:aws-us-gov:lambda:us-gov-west-1:1:function:fn"])
    dirty = _f("aws:lambda:function", ["arn:aws-cn:health:cn-north-1::event/x"])

    assert audit_resource_ids([clean]) == {}
    assert audit_resource_ids([dirty]) == {"resource-ids-foreign-service": 1}


def test_one_bad_id_among_many_flags_the_finding_once():
    findings = [
        _f(
            "aws:lambda:function",
            ["arn:aws:lambda:us-east-1:1:function:a", HEALTH_EVENT_ARN],
        )
    ]

    assert audit_resource_ids(findings) == {"resource-ids-foreign-service": 1}


def test_each_offending_finding_is_counted():
    findings = [
        _f("aws:lambda:function", [HEALTH_EVENT_ARN]),
        _f("aws:rds:db", [HEALTH_EVENT_ARN]),
        _f("aws:s3:bucket", ["clean-bucket"]),
    ]

    assert audit_resource_ids(findings) == {"resource-ids-foreign-service": 2}


def test_an_empty_run_is_clean():
    assert audit_resource_ids([]) == {}


# --- the audit actually runs on a finished run -------------------------------------------------


def _run(findings, contract_violations=None):
    now = datetime.now(UTC)
    return AgentRun(
        agent_id="sunset-scanner",
        agent_version="0.0.0",
        run_id="r-1",
        run_started_at=now,
        run_completed_at=now,
        run_status="success",
        contract_violations=contract_violations,
        scope=Scope(aws_account_id="1", aws_region="us-east-1", environment="prod"),
        summary=RunSummary(
            findings_count=len(findings),
            severity_counts=SeverityCounts.from_findings(findings),
            headline="h",
        ),
        metrics=RunMetrics(
            tokens_input=0, tokens_output=0, model_cost_usd=0.0, duration_seconds=1.0
        ),
        findings=findings,
    )


def test_building_a_run_records_the_violation_without_any_wiring():
    """Every agent builds an AgentRun, including drift-watcher, which has no LLM step and so
    never reaches output_contract.apply_review. Nine wired call sites would be nine chances to
    forget the tenth agent."""
    run = _run([_f("aws:lambda:function", [HEALTH_EVENT_ARN])])

    assert run.contract_violations == {"resource-ids-foreign-service": 1}


def test_a_clean_run_gains_nothing():
    """The field must stay None on a clean no-LLM run: None means there was no review to check,
    and turning it into {} would change what the dashboard reads."""
    run = _run([_f("aws:lambda:function", ["checkout"])])

    assert run.contract_violations is None


def test_existing_llm_violations_are_preserved_not_replaced():
    run = _run(
        [_f("aws:lambda:function", [HEALTH_EVENT_ARN])],
        contract_violations={"narrative-count": 2},
    )

    assert run.contract_violations == {"narrative-count": 2, "resource-ids-foreign-service": 1}


def test_the_audit_never_raises_on_a_finished_run():
    """A crash here would set run_error, which drives run_status, so a mislabelled finding would
    show a healthy account as failed. Reporting is the only acceptable behaviour."""
    run = _run([sample_finding(finding_id="odd", ids=[HEALTH_EVENT_ARN])])

    assert run.run_status == "success"
    assert run.contract_violations == {"resource-ids-foreign-service": 1}
