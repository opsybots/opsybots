# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from collections.abc import Collection
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .resource_audit import audit_resource_ids

Severity = Literal["critical", "high", "medium", "low", "info"]
RunStatus = Literal["success", "partial", "failure"]
ActionType = Literal["manual_review", "auto_remediable", "informational"]
Confidence = Literal["high", "medium", "low"]


# One fleet-wide cap on how many resource ids a single finding carries. Capping at the call
# site instead is what let a finding claim 214 resources while shipping 200 (#226).
RESOURCE_ID_CAP = 200


class Resource(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str = Field(description="aws:service:resource (e.g. aws:ec2:volume)")
    ids: list[str]
    region: str | None = None
    total_count: int | None = Field(
        default=None,
        description=(
            "How many resources the scanner found, before any cap. None means not recorded, "
            "which is every finding written before this field existed. Independent of both "
            "truncation and suppression filtering."
        ),
    )

    @classmethod
    def capped(
        cls,
        *,
        type: str,
        ids: list[str],
        region: str | None = None,
        cap: int = RESOURCE_ID_CAP,
    ) -> "Resource":
        """Build a Resource from a FULL id list, storing at most ``cap`` ids and recording
        how many there really were.

        This is the only intended way for a scanner to build a Resource from a collection it
        did not itself bound. Slicing at the call site loses the total, so the finding's
        title and its id list silently disagree.
        """
        return cls(type=type, ids=list(ids[:cap]), region=region, total_count=len(ids))

    @property
    def unlisted_count(self) -> int:
        """How many resources the scanner found that ``ids`` has no room for.

        0 when ``total_count`` was never recorded, because unknown is not "more". Read it BEFORE
        suppression: that takes accepted ids out of ``ids`` and leaves ``total_count`` alone, so
        afterwards this would count the accepted ones too.
        """
        return max(0, (self.total_count or 0) - len(self.ids))

    def without(self, dropped: Collection[str]) -> "Resource":
        """This resource minus ids the finding no longer covers, because another finding already
        reports them.

        They leave ``total_count`` too. Trimming ``ids`` alone would make them read as found but
        not listed. An ACCEPTED resource is the opposite case and stays in the count.
        """
        kept = [i for i in self.ids if i not in dropped]
        total = self.total_count
        if total is not None:
            total -= len(self.ids) - len(kept)
        return self.model_copy(update={"ids": kept, "total_count": total})


class Evidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str | None = None
    raw: Any | None = None
    s3_ref: str | None = None


class Recommendation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str
    # What a scanner's fix can lose, cut off or make permanent. The output contract appends it to
    # `summary` after the review. Excluded from every dump so the model never reads it (being told
    # of warnings moved severity grades) and schema v1.0 is unchanged.
    warning: str | None = Field(default=None, exclude=True)
    estimated_impact_usd_monthly: float | None = None
    confidence: Confidence
    action_type: ActionType


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str
    severity: Severity
    title: str
    description: str
    resource: Resource
    evidence: Evidence
    recommendation: Recommendation
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] | None = None


class Scope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    aws_account_id: str
    aws_region: str
    environment: str
    # Which subset of an agent's checks this run covered, for agents that scan at more than one
    # depth. Only security-scanner does today ("tier1" = the daily fast pass, "full" = weekly
    # everything); every other agent leaves it None, which means "this agent has one tier", NOT
    # "unknown tier".
    #
    # Additive to the v1.0 contract, and deliberately so despite extra="forbid" (#310). Without it
    # the depth flowed IN through the EventBridge invoke input and never came back OUT, so nothing
    # downstream could tell a 10-check daily pass from a 17-check weekly one. A reader presented
    # whichever ran last as the agent's coverage, which UNDERSTATES risk on a security agent: a
    # clean daily pass sits in front of a weekly one that is still finding things.
    #
    # Free-form rather than an enum on purpose. The schema is the shared contract and tier names
    # are an agent's own vocabulary, so pinning security-scanner's two here would make every future
    # agent's tiering a shared-schema change.
    scan_mode: str | None = None


class SeverityCounts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0

    @classmethod
    def from_findings(cls, findings: list[Finding]) -> "SeverityCounts":
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            counts[f.severity] += 1
        return cls(**counts)


class RunSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    findings_count: int
    severity_counts: SeverityCounts
    headline: str


class RunMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tokens_input: int
    tokens_output: int
    model_cost_usd: float
    duration_seconds: float
    # Inference provenance. None means UNKNOWN, never a default: any run written before this
    # field existed has no value, and reading absent as "us-east-1" would manufacture exactly
    # the residency claim this work exists to make true. Same convention as
    # Resource.total_count and contract_violations.
    model_id: str | None = None
    inference_region: str | None = None
    # reviewed = the LLM graded this run. fallback = Bedrock failed and raw candidate findings
    # were written un-reviewed. disabled = no LLM by design (drift-watcher, or --no-llm).
    # None = a run written before this field existed.
    llm_status: Literal["reviewed", "fallback", "disabled"] | None = None


class CheckResult(BaseModel):
    """What one planned scan did, so a reader can tell a pass from a check that never ran.

    Findings record what is wrong. This records what was looked at, which is the only way a
    dashboard can honestly say a practice is in place: the absence of a finding is equally
    consistent with a pass, a crashed scanner, and a check nobody ran.

    error_kind is the exception CLASS name and never its message. run_error keeps the full text;
    this field is rendered, aggregated and exported, and a boto3 message can carry an ARN. Same
    rule contract_violations follows.
    """

    model_config = ConfigDict(extra="forbid")

    name: str = Field(description="The plan's check name, e.g. 'cloudtrail_posture'")
    status: Literal["pass", "fail", "accepted", "error"]
    findings_count: int = 0
    worst_severity: Severity | None = None
    error_kind: str | None = None
    # The AWS reads this check was refused, by IAM action and count. None = a run written before
    # this field existed (unknown, never zero); {} = nothing was refused.
    unread: dict[str, int] | None = None


class AgentRun(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    agent_id: str
    agent_version: str
    run_id: str
    run_started_at: datetime
    run_completed_at: datetime
    run_status: RunStatus
    run_error: str | None = None
    # Per-rule counts from opsybots_agents.output_contract. {} means the contract ran and
    # found nothing; None means there was no LLM review to check (Bedrock fallback, --no-llm,
    # or a run written before v0.16.0). Counts only, never prose: the value must stay free of
    # customer resource identifiers so it is safe to render, log and aggregate.
    contract_violations: dict[str, int] | None = None
    # What each planned scan did, from opsybots_agents.scanning.build_check_results.
    #
    # None means the run predates this field, so the answer is UNKNOWN; [] means the agent ran
    # and has no plan (drift-watcher, which only diffs an inventory snapshot). The distinction is
    # permanent and load-bearing: reading absent as "nothing passed" would render several hundred
    # stored runs as a fleet-wide failure, and reading it as "everything passed" would be a lie of
    # exactly the kind this field exists to prevent. Same convention as Resource.total_count.
    checks: list[CheckResult] | None = None
    scope: Scope
    summary: RunSummary
    metrics: RunMetrics
    findings: list[Finding]

    @model_validator(mode="after")
    def _audit_semantics(self) -> "AgentRun":
        """Record semantic violations that hold over the FINISHED run (#297).

        Here rather than in each runner because this is the one thing every agent builds,
        including drift-watcher, which has no LLM step and so never reaches
        `output_contract.apply_review`. Nine wired call sites would be nine chances for the
        tenth agent to be forgotten; enforcing at construction makes it unbypassable, the same
        reasoning that put the LLM contract inside `apply_review`.

        Additive and non-raising. These agents run in a customer's account, where a crash over
        a mislabelled finding is far worse than the mislabel, and `run_error` drives
        `run_status`, so raising here would show a healthy account as failed.

        `model_copy` does not re-run validation, so a copied run keeps the flags computed when
        it was built rather than silently recomputing them against filtered findings.
        """
        violations = audit_resource_ids(self.findings)
        if violations:
            merged = dict(self.contract_violations or {})
            for rule, count in violations.items():
                merged[rule] = merged.get(rule, 0) + count
            object.__setattr__(self, "contract_violations", merged)
        return self
