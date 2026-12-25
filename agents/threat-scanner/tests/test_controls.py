# SPDX-License-Identifier: Apache-2.0
import pytest
from botocore.exceptions import ClientError

from opsybots_agents.refusals import capture_refusals
from opsybots_agents.severity import SEVERITY_CEILING_KEY
from threat_scanner.scanners.controls import _control_filters, scan_securityhub_controls


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        self.last_kwargs = kwargs
        return iter(self._pages)


class _FakeSH:
    def __init__(self, hub_error=None, findings=None, finding_count=None):
        self._hub_error = hub_error
        if finding_count is not None:
            # Synthesize finding_count low-severity controls so the truncation path can be
            # exercised without hand-listing hundreds of findings; low severity keeps them all
            # in the minor roll-up rather than exploding into per-control major findings.
            findings = [_control(f"C{i}", "LOW", f"r-{i}") for i in range(finding_count)]
        self._findings = findings or []
        self.paginator = _FakePaginator([{"Findings": self._findings}])

    def describe_hub(self):
        if self._hub_error:
            raise self._hub_error
        return {"HubArn": "arn:aws:securityhub:us-east-1:111:hub/default"}

    def get_paginator(self, name):
        assert name == "get_findings"
        return self.paginator


def _client_error(code):
    return ClientError({"Error": {"Code": code, "Message": code}}, "DescribeHub")


def _control(cid, label, resource_id):
    return {
        "Compliance": {"SecurityControlId": cid, "Status": "FAILED"},
        "Severity": {"Label": label},
        "Title": f"{cid} title",
        "Resources": [{"Id": resource_id}],
    }


def test_filters_exclude_guardduty_and_inspector_products():
    values = {e["Value"] for e in _control_filters("us-east-1")["ProductName"]}
    comparisons = {e["Comparison"] for e in _control_filters("us-east-1")["ProductName"]}
    assert values == {"GuardDuty", "Inspector"}
    assert comparisons == {"NOT_EQUALS"}


def test_not_subscribed_emits_one_low_nudge():
    out = scan_securityhub_controls(
        "us-east-1", _FakeSH(hub_error=_client_error("InvalidAccessException"))
    )
    assert len(out) == 1
    assert out[0].severity == "low"
    assert out[0].finding_id == "threat-securityhub-disabled-us-east-1"


def test_access_denied_raises_as_scanner_error():
    with pytest.raises(ClientError):
        scan_securityhub_controls("us-east-1", _FakeSH(hub_error=_client_error("AccessDenied")))


class _DeniedGetFindings(_FakeSH):
    def __init__(self, code):
        super().__init__()
        self._code = code

    def get_paginator(self, name):
        code = self._code

        class _P:
            def paginate(self, **kwargs):
                raise ClientError({"Error": {"Code": code, "Message": code}}, "GetFindings")

        return _P()


def test_a_refused_get_findings_is_recorded_not_passed():
    with capture_refusals() as rec:
        assert (
            scan_securityhub_controls("us-east-1", _DeniedGetFindings("AccessDeniedException"))
            == []
        )
    assert rec == {"securityhub:GetFindings": 1}


def test_throttling_on_get_findings_raises():
    with capture_refusals() as rec, pytest.raises(ClientError):
        scan_securityhub_controls("us-east-1", _DeniedGetFindings("ThrottlingException"))
    assert rec == {}


def test_failing_high_control_becomes_its_own_finding():
    sh = _FakeSH(
        findings=[
            _control("S3.8", "HIGH", "arn:aws:s3:::b1"),
            _control("S3.8", "HIGH", "arn:aws:s3:::b2"),
        ]
    )
    out = scan_securityhub_controls("us-east-1", sh)
    assert len(out) == 1
    assert out[0].severity == "high"
    assert set(out[0].resource.ids) == {"arn:aws:s3:::b1", "arn:aws:s3:::b2"}


def test_medium_low_controls_roll_up_into_summary():
    sh = _FakeSH(findings=[_control("IAM.7", "MEDIUM", "u1"), _control("EC2.2", "LOW", "sg-1")])
    out = scan_securityhub_controls("us-east-1", sh)
    assert len(out) == 1
    assert out[0].finding_id == "threat-control-minor-us-east-1"
    assert out[0].severity == "medium"


def test_individual_control_findings_carry_their_native_severity_as_a_ceiling():
    """The controls lens is a passthrough: Security Hub already graded this, so the review may
    lower it but never raise it above what the detector said.

    Both bands are present on purpose. With only a `high` fixture the assertion passes against a
    hardcoded `"high"`, and that mutation is not a harmless one: the ceiling is enforced LAST in
    `clamp_severity`, so a critical control stamped `high` is dragged DOWN to high and reported as
    a contract violation the model never committed. The bug runs toward under-grading the most
    severe findings, which is the direction least likely to be noticed.
    """
    sh = _FakeSH(
        findings=[
            _control("S3.8", "HIGH", "arn:aws:s3:::b1"),
            _control("IAM.1", "CRITICAL", "arn:aws:iam::1:root"),
        ]
    )
    out = scan_securityhub_controls("us-east-1", sh)
    individual = [
        f for f in out if f.finding_id.startswith("threat-control-") and "minor" not in f.finding_id
    ]
    assert {f.severity for f in individual} == {"high", "critical"}, (
        "fixture must span more than one band, or the assertion below cannot tell the stamped "
        "value from a literal"
    )
    for f in individual:
        assert (f.metadata or {})[SEVERITY_CEILING_KEY] == f.severity


def test_the_roll_up_and_coverage_findings_get_no_ceiling():
    """They are already SEVERITY_PINNED_TAGS, which bypasses every rule including this one, so a
    ceiling on them would be inert and would imply a bound that is not doing the work.

    Covers all three pinned findings this lens can emit, which takes two fixtures: the roll-up and
    the truncation notice come from a normal capped scan, but the not-subscribed nudge is on the
    early-return branch and no findings fixture reaches it.
    """
    capped = scan_securityhub_controls("us-east-1", _FakeSH(finding_count=501))
    disabled = scan_securityhub_controls(
        "us-east-1", _FakeSH(hub_error=_client_error("InvalidAccessException"))
    )
    pinned = [f for f in capped + disabled if {"summary", "coverage"} & set(f.tags)]
    assert {f.finding_id for f in pinned} == {
        "threat-control-minor-us-east-1",
        "threat-controls-truncated-us-east-1",
        "threat-securityhub-disabled-us-east-1",
    }, "fixtures must reach every pinned finding this lens emits"
    for f in pinned:
        assert SEVERITY_CEILING_KEY not in (f.metadata or {})


def test_get_findings_uses_exclusion_filter_and_severity_sort():
    sh = _FakeSH(
        findings=[
            _control("S3.8", "HIGH", "arn:aws:s3:::b1"),
        ]
    )
    scan_securityhub_controls("us-east-1", sh)
    assert sh.paginator.last_kwargs["Filters"] == _control_filters("us-east-1")
    assert sh.paginator.last_kwargs["SortCriteria"] == [
        {"Field": "SeverityNormalized", "SortOrder": "desc"}
    ]


def test_get_findings_is_scoped_to_the_scanned_region():
    """With a cross-region finding aggregator, GetFindings in the aggregation region returns every
    linked region's findings too. This lens runs once per region, so without the Region filter
    the aggregation region re-reports every other region's failing controls under its own name,
    and those findings also spend its 500-finding cap. Found live on an ALL_REGIONS aggregator:
    the us-east-1 run's ECS.5 carried 103 resources, 31 of them the us-east-2 and sa-east-1
    resources those regions' own runs reported again.

    Not us-east-1 on purpose, so a hardcoded default region cannot pass.
    """
    sh = _FakeSH(findings=[_control("S3.8", "HIGH", "arn:aws:s3:::b1")])
    scan_securityhub_controls("sa-east-1", sh)
    assert sh.paginator.last_kwargs["Filters"]["Region"] == [
        {"Comparison": "EQUALS", "Value": "sa-east-1"}
    ]


def test_no_truncation_notice_below_the_cap():
    out = scan_securityhub_controls("us-east-1", _FakeSH(finding_count=10))
    assert not [f for f in out if "truncated" in f.tags]


def test_truncation_notice_does_not_claim_a_total():
    out = scan_securityhub_controls("us-east-1", _FakeSH(finding_count=900))
    notice = [f for f in out if "truncated" in f.tags]
    assert len(notice) == 1
    assert notice[0].finding_id == "threat-controls-truncated-us-east-1"
    assert notice[0].evidence.raw["read"] == 500
    assert "total" not in notice[0].evidence.raw
    assert notice[0].evidence.raw["more_remain"] is True


def test_no_notice_when_total_is_exactly_the_cap():
    # Regression: everything was read, nothing was truncated, so no notice may fire.
    out = scan_securityhub_controls("us-east-1", _FakeSH(finding_count=500))
    assert not [f for f in out if "truncated" in f.tags]


def test_notice_fires_one_over_the_cap():
    out = scan_securityhub_controls("us-east-1", _FakeSH(finding_count=501))
    notice = [f for f in out if "truncated" in f.tags]
    assert len(notice) == 1
    assert notice[0].evidence.raw["read"] == 500
    assert notice[0].evidence.raw["more_remain"] is True


# --- resource.type names the resource, not the detector (#374) --------------------------------
#
# This lens hardcoded `aws:securityhub:control`, which names the DETECTOR rather than any
# resource. `resource_audit.audit_resource_ids` flags a finding whose declared type names one
# service while its ids are ARNs of another, and on the reference corpus this lens tripped it on
# 199 of 283 findings. Nothing repairs it, so the finding ships mislabelled and any consumer
# grouping by resource type misroutes it.
#
# Measured before fixing: 57 of 57 findings in the post-regrouping window carry ARNs of exactly
# ONE service, so the type is derivable and the `Resource` model expresses it fine. The same
# agent already does this: `threat-vuln` emits aws:ecr:repository / aws:ec2:instance /
# aws:lambda:function rather than aws:inspector2:finding.


def _one_control(cid, label, resource_ids):
    sh = _FakeSH(
        findings=[
            {
                "Compliance": {"SecurityControlId": cid, "Status": "FAILED"},
                "Severity": {"Label": label},
                "Title": f"{cid} title",
                "Resources": [{"Id": r} for r in resource_ids],
            }
        ]
    )
    return next(
        f
        for f in scan_securityhub_controls("us-east-1", sh)
        if f.finding_id.startswith("threat-control-")
        and not f.finding_id.startswith("threat-control-minor")
    )


@pytest.mark.parametrize(
    "arn,expected",
    [
        ("arn:aws:ec2:sa-east-1:111:security-group/sg-0c70", "aws:ec2:security-group"),
        ("arn:aws:kms:us-east-1:111:key/93d3138d", "aws:kms:key"),
        ("arn:aws:elasticache:sa-east-1:111:cluster:prd", "aws:elasticache:cluster"),
        ("arn:aws:ecs:sa-east-1:111:task-definition/fw-logger:19", "aws:ecs:task-definition"),
        ("arn:aws:guardduty:us-east-1:111:detector/abc123", "aws:guardduty:detector"),
    ],
)
def test_the_declared_type_names_the_resource_not_the_detector(arn, expected):
    assert _one_control("EC2.19", "HIGH", [arn]).resource.type == expected


def test_the_audit_that_flagged_this_lens_now_passes():
    """The rule that produced the 199, run against this lens's own output."""
    from opsybots_agents.resource_audit import audit_resource_ids

    finding = _one_control("EC2.19", "HIGH", ["arn:aws:ec2:sa-east-1:111:security-group/sg-0c70"])

    assert audit_resource_ids([finding]) == {}


def test_a_bucket_style_arn_with_no_kind_segment_still_names_its_service():
    """`arn:aws:s3:::bucket` has no resource-type segment, so the kind cannot be read off it.
    The SERVICE is what the audit checks and what a consumer groups by, so it must still be
    right; the kind falls back rather than inventing one out of the bucket name."""
    t = _one_control("S3.1", "HIGH", ["arn:aws:s3:::my-bucket"]).resource.type

    assert t.startswith("aws:s3:")
    assert "my-bucket" not in t


def test_mixed_services_do_not_silently_pick_the_first():
    """Never observed (57 of 57 were homogeneous), which is exactly why it must not guess: a
    silent first-wins would misroute every id after the first if a control ever spans
    services."""
    f = _one_control(
        "MIX.1",
        "HIGH",
        ["arn:aws:ec2:us-east-1:111:instance/i-1", "arn:aws:s3:::some-bucket"],
    )

    assert f.resource.type not in ("aws:ec2:instance", "aws:s3:bucket")


def test_the_minor_rollup_keeps_the_control_type():
    """Its ids are CONTROL IDs, not ARNs, so `aws:securityhub:control` is the honest type there,
    and the audit never flagged it."""
    sh = _FakeSH(findings=[_control("C1", "LOW", "arn:aws:ec2:us-east-1:111:instance/i-1")])

    rollup = next(
        f
        for f in scan_securityhub_controls("us-east-1", sh)
        if f.finding_id.startswith("threat-control-minor")
    )

    assert rollup.resource.type == "aws:securityhub:control"


def test_guardduty_control_family_is_excluded():
    """security-scanner owns detector enablement posture; threat-scanner owns reading findings.

    These arrive through Security Hub rather than a direct check, so the existing carve-out never
    caught them, and they ranked "turn on a GuardDuty feature" above every real detection this
    agent reports (#378). Filed as #386 so nothing owns them silently.
    """
    sh = _FakeSH(
        findings=[
            _control("GuardDuty.11", "HIGH", "arn:aws:ec2:us-east-1:111:instance/i-1"),
            _control("EC2.2", "HIGH", "arn:aws:ec2:us-east-1:111:security-group/sg-1"),
        ]
    )
    out = scan_securityhub_controls("us-east-1", sh)
    titles = " ".join(f.title for f in out)
    assert "GuardDuty.11" not in titles
    assert "EC2.2" in titles


def test_a_control_that_merely_mentions_guardduty_survives():
    """The predicate is the control-id FAMILY, not the word. A prefix match on the id is the whole
    rule; anything looser would silently drop unrelated controls."""
    sh = _FakeSH(
        findings=[_control("Config.1", "HIGH", "arn:aws:guardduty:us-east-1:111:detector/d-1")]
    )
    out = scan_securityhub_controls("us-east-1", sh)
    assert [f for f in out if "Config.1" in f.title]


def test_excluding_the_whole_family_emits_nothing_rather_than_an_empty_rollup():
    sh = _FakeSH(
        findings=[_control("GuardDuty.5", "HIGH", "arn:aws:ec2:us-east-1:111:instance/i-1")]
    )
    assert scan_securityhub_controls("us-east-1", sh) == []


def test_excluded_guardduty_controls_do_not_spend_cap_slots():
    """The exclusion ran AFTER the list was built and capped, so GuardDuty.* findings sorted
    near the top by SeverityNormalized occupied cap slots and were then thrown away. A real
    failing control sorted just past the pre-exclusion 500th position was never read at all,
    and the truncation notice could fire purely because of findings that were discarded."""
    findings = [
        _control(f"GuardDuty.{i}", "HIGH", f"arn:aws:ec2:us-east-1:111:instance/i-{i}")
        for i in range(450)
    ]
    findings += [
        _control(f"EC2.{i}", "HIGH", f"arn:aws:ec2:us-east-1:111:security-group/sg-{i}")
        for i in range(60)
    ]
    out = scan_securityhub_controls("us-east-1", _FakeSH(findings=findings))
    titles = " ".join(f.title for f in out)
    # Every one of the 60 real controls survives; none was pushed past the cap.
    for i in range(60):
        assert f"EC2.{i}:" in titles or f"EC2.{i} " in titles
    assert "GuardDuty." not in titles
    # And the notice must not fire: the real failing set is 60, far below the cap.
    assert not [f for f in out if "truncated" in f.tags]
