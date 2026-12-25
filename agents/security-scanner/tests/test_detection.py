# SPDX-License-Identifier: Apache-2.0
import pytest
from botocore.exceptions import ClientError
from opsybots_agents.refusals import capture_refusals


def _denied(op, message="x"):
    return ClientError({"Error": {"Code": "AccessDenied", "Message": message}}, op)


def _throttled(op):
    return ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, op)


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _RaisingPaginator:
    """get_paginator() itself must never raise; the error only surfaces once the caller
    starts iterating pages, which is how real botocore paginators behave."""

    def __init__(self, error):
        self._error = error

    def paginate(self, **kwargs):
        def _pages():
            raise self._error
            yield  # pragma: no cover - unreachable, keeps this a generator function

        return _pages()


class _FakeSingleOperationClient:
    """Serves exactly one paginated operation, as the given pages or as an error."""

    def __init__(self, operation, pages=None, error=None):
        self._operation = operation
        self._pages = pages
        self._error = error

    def get_paginator(self, name):
        assert name == self._operation
        if self._error is not None:
            return _RaisingPaginator(self._error)
        return _FakePaginator(self._pages)


class _FlowLogPaginator:
    def __init__(self, pages_by_vpc_id):
        self._pages_by_vpc_id = pages_by_vpc_id

    def paginate(self, Filter):
        vpc_id = Filter[0]["Values"][0]
        return iter(self._pages_by_vpc_id[vpc_id])


class _FakeEC2VpcFlowLogs:
    """Every VPC has a network interface in it unless `empty` names it."""

    def __init__(self, vpc_pages, flow_log_pages_by_vpc_id, empty=(), interfaces_error=None):
        self._vpc_paginator = _FakePaginator(vpc_pages)
        self._flow_log_pages_by_vpc_id = flow_log_pages_by_vpc_id
        self._empty = set(empty)
        self._interfaces_error = interfaces_error

    def get_paginator(self, name):
        if name == "describe_vpcs":
            return self._vpc_paginator
        if name == "describe_network_interfaces":
            empty, error = self._empty, self._interfaces_error

            class _Interfaces:
                def paginate(self, Filters, PaginationConfig):
                    if error:
                        raise error
                    (vpc_id,) = Filters[0]["Values"]
                    found = [] if vpc_id in empty else [{"NetworkInterfaceId": "eni-1"}]
                    # EC2 may answer a filtered read with an empty page and more to come.
                    return iter([{"NetworkInterfaces": []}, {"NetworkInterfaces": found}])

            return _Interfaces()
        assert name == "describe_flow_logs"
        return _FlowLogPaginator(self._flow_log_pages_by_vpc_id)


def test_vpc_with_active_flow_log_on_second_page_is_not_flagged():
    from security_scanner.scanners import scan_vpc_flow_logs_coverage

    # The VPC's flow log is INACTIVE on page one and ACTIVE on page two. The VPC
    # only reads as covered if every flow-log page is read, not just the first.
    ec2 = _FakeEC2VpcFlowLogs(
        vpc_pages=[{"Vpcs": [{"VpcId": "vpc-1", "IsDefault": False, "CidrBlock": "10.0.0.0/16"}]}],
        flow_log_pages_by_vpc_id={
            "vpc-1": [
                {"FlowLogs": [{"FlowLogId": "fl-1", "FlowLogStatus": "INACTIVE"}]},
                {"FlowLogs": [{"FlowLogId": "fl-2", "FlowLogStatus": "ACTIVE"}]},
            ]
        },
    )
    findings = scan_vpc_flow_logs_coverage("us-east-1", ec2)
    assert findings == []


def test_vpc_with_no_active_flow_log_at_all_is_flagged():
    from security_scanner.scanners import scan_vpc_flow_logs_coverage

    ec2 = _FakeEC2VpcFlowLogs(
        vpc_pages=[{"Vpcs": [{"VpcId": "vpc-2", "IsDefault": False, "CidrBlock": "10.1.0.0/16"}]}],
        flow_log_pages_by_vpc_id={
            "vpc-2": [{"FlowLogs": [{"FlowLogId": "fl-3", "FlowLogStatus": "INACTIVE"}]}]
        },
    )
    findings = scan_vpc_flow_logs_coverage("us-east-1", ec2)
    assert len(findings) == 1
    assert findings[0].resource.ids == ["vpc-2"]


def _unlogged_vpcs(*ids, **kw):
    from security_scanner.scanners import scan_vpc_flow_logs_coverage

    ec2 = _FakeEC2VpcFlowLogs(
        [{"Vpcs": [{"VpcId": i, "IsDefault": i == "vpc-default"} for i in ids]}],
        {i: [{"FlowLogs": []}] for i in ids},
        **kw,
    )
    return scan_vpc_flow_logs_coverage("us-east-1", ec2)


def test_an_unused_default_vpc_without_flow_logs_is_low_and_stays_there():
    """AWS puts a default VPC in every region of a new account, with nothing in it. Its missing
    flow log records no traffic, and it read as critical on an account's first scan."""
    (finding,) = _unlogged_vpcs("vpc-default", empty=["vpc-default"])
    assert finding.finding_id == "sec-vpc-no-flow-logs-us-east-1"
    assert finding.severity == "low"
    assert finding.title == "The unused default VPC has no active flow logs in us-east-1"
    assert finding.metadata == {"severity_ceiling": "low"}
    # What one look can say: a task that comes and goes leaves no interface between runs.
    assert "nothing had a network interface in it when this scan looked" in finding.description
    assert finding.evidence.raw[0]["unused_default"] is True


def test_an_empty_vpc_somebody_made_keeps_its_full_grade():
    """A network for scheduled tasks, or scaled to zero, has no interface at the moment of a scan
    and carries traffic an hour later."""
    (finding,) = _unlogged_vpcs("vpc-batch", empty=["vpc-batch"])
    assert finding.severity == "high"
    assert finding.metadata == {"compliance_signal": True}
    assert finding.title == "1 VPC without active flow logs in us-east-1"


def test_a_vpc_in_use_without_flow_logs_grades_as_before():
    (finding,) = _unlogged_vpcs("vpc-app")
    assert finding.severity == "high"
    assert finding.metadata == {"compliance_signal": True}
    assert finding.evidence.raw[0]["unused_default"] is False


def test_the_other_vpcs_lead_and_an_unused_default_one_is_named_as_such():
    (finding,) = _unlogged_vpcs("vpc-default", "vpc-app", empty=["vpc-default"])
    assert finding.severity == "high"
    assert finding.resource.ids == ["vpc-app", "vpc-default"]
    assert (
        finding.title
        == "2 VPCs without active flow logs in us-east-1, one of them the unused default VPC"
    )


def test_a_vpc_whose_interfaces_cannot_be_read_counts_as_in_use():
    with capture_refusals() as rec:
        (finding,) = _unlogged_vpcs(
            "vpc-default", interfaces_error=_denied("DescribeNetworkInterfaces")
        )
    assert finding.severity == "high"
    assert rec == {"ec2:DescribeNetworkInterfaces": 1}


class _FlowLogsRefusedFor(_FakeEC2VpcFlowLogs):
    """Refuses (or throttles) the flow-log read for the named VPCs."""

    def __init__(self, vpc_pages, flow_log_pages_by_vpc_id, refused, error):
        super().__init__(vpc_pages, flow_log_pages_by_vpc_id)
        self._refused = set(refused)
        self._error = error

    def get_paginator(self, name):
        if name != "describe_flow_logs":
            return super().get_paginator(name)
        refused, error, pages = self._refused, self._error, self._flow_log_pages_by_vpc_id

        class _P:
            def paginate(self, Filter):
                vpc_id = Filter[0]["Values"][0]
                if vpc_id in refused:
                    raise error
                return iter(pages[vpc_id])

        return _P()


def test_vpc_flow_logs_every_vpc_refused_records_the_count():
    from security_scanner.scanners import scan_vpc_flow_logs_coverage

    ec2 = _FlowLogsRefusedFor(
        [{"Vpcs": [{"VpcId": "vpc-1"}, {"VpcId": "vpc-2"}]}],
        {},
        {"vpc-1", "vpc-2"},
        _denied("DescribeFlowLogs"),
    )
    with capture_refusals() as rec:
        assert scan_vpc_flow_logs_coverage("us-east-1", ec2) == []
    assert rec == {"ec2:DescribeFlowLogs": 2}


def test_vpc_flow_logs_one_refused_vpc_beside_readable_ones():
    from security_scanner.scanners import scan_vpc_flow_logs_coverage

    ec2 = _FlowLogsRefusedFor(
        [{"Vpcs": [{"VpcId": "vpc-1"}, {"VpcId": "vpc-2"}]}],
        {"vpc-2": [{"FlowLogs": []}]},
        {"vpc-1"},
        _denied("DescribeFlowLogs"),
    )
    with capture_refusals() as rec:
        findings = scan_vpc_flow_logs_coverage("us-east-1", ec2)
    assert findings[0].resource.ids == ["vpc-2"]
    assert rec == {"ec2:DescribeFlowLogs": 1}


def test_vpc_flow_logs_throttling_raises():
    from security_scanner.scanners import scan_vpc_flow_logs_coverage

    ec2 = _FlowLogsRefusedFor(
        [{"Vpcs": [{"VpcId": "vpc-1"}]}], {}, {"vpc-1"}, _throttled("DescribeFlowLogs")
    )
    with capture_refusals():
        with pytest.raises(ClientError):
            scan_vpc_flow_logs_coverage("us-east-1", ec2)


def test_guardduty_detector_on_the_second_page_is_not_reported_as_disabled():
    from security_scanner.scanners import scan_guardduty_enabled

    # The detector shows up only on page two. A first-page-only read reports the region as
    # having no GuardDuty at all, a false high-severity detection gap.
    gd = _FakeSingleOperationClient(
        "list_detectors", pages=[{"DetectorIds": []}, {"DetectorIds": ["det-1"]}]
    )
    assert scan_guardduty_enabled("us-east-1", gd) == []


def test_guardduty_with_no_detector_on_any_page_is_flagged():
    from security_scanner.scanners import scan_guardduty_enabled

    gd = _FakeSingleOperationClient(
        "list_detectors", pages=[{"DetectorIds": []}, {"DetectorIds": []}]
    )
    findings = scan_guardduty_enabled("us-east-1", gd)
    assert [f.finding_id for f in findings] == ["sec-guardduty-not-enabled-us-east-1"]
    assert findings[0].resource.ids == ["(none)"]


def test_guardduty_refused_writes_no_error_finding_and_records_the_action():
    from opsybots_agents.scanning import PlannedScan, run_scan
    from security_scanner.scanners import scan_guardduty_enabled

    error = _denied(
        "ListDetectors",
        "User: arn:aws:sts::123456789012:assumed-role/scan/s is not authorized to perform: "
        "guardduty:ListDetectors because no identity-based policy allows it",
    )
    gd = _FakeSingleOperationClient("list_detectors", error=error)
    res = run_scan(
        PlannedScan(
            "guardduty_enabled", "detection", lambda: scan_guardduty_enabled("us-east-1", gd)
        )
    )
    assert res.findings == []
    assert res.error is None
    assert res.unread == {"guardduty:ListDetectors": 1}


def test_guardduty_throttling_is_a_scanner_error_not_a_finding():
    from opsybots_agents.scanning import PlannedScan, run_scan
    from security_scanner.scanners import scan_guardduty_enabled

    gd = _FakeSingleOperationClient("list_detectors", error=_throttled("ListDetectors"))
    res = run_scan(
        PlannedScan(
            "guardduty_enabled", "detection", lambda: scan_guardduty_enabled("us-east-1", gd)
        )
    )
    assert res.findings == []
    assert res.error_kind == "ClientError"
    assert res.unread == {}


def test_active_access_analyzer_on_the_second_page_is_not_reported_as_missing():
    from security_scanner.scanners import scan_access_analyzer_enabled

    # Page one holds only an analyzer that is still being created; the ACTIVE one is on
    # page two. A first-page-only read claims Access Analyzer is not enabled here.
    aa = _FakeSingleOperationClient(
        "list_analyzers",
        pages=[
            {"analyzers": [{"name": "pending", "status": "CREATING"}]},
            {"analyzers": [{"name": "live", "status": "ACTIVE", "type": "ACCOUNT"}]},
        ],
    )
    assert scan_access_analyzer_enabled("us-east-1", aa) == []


def test_access_analyzer_with_no_active_analyzer_on_any_page_is_flagged():
    from security_scanner.scanners import scan_access_analyzer_enabled

    aa = _FakeSingleOperationClient(
        "list_analyzers",
        pages=[
            {"analyzers": [{"name": "pending", "status": "CREATING", "type": "ACCOUNT"}]},
            {"analyzers": [{"name": "dead", "status": "FAILED", "type": "ACCOUNT"}]},
        ],
    )
    findings = scan_access_analyzer_enabled("us-east-1", aa)
    assert [f.finding_id for f in findings] == ["sec-access-analyzer-not-enabled-us-east-1"]
    assert findings[0].resource.ids == ["(none)"]


def test_access_analyzer_refused_records_the_action_and_reports_nothing():
    from security_scanner.scanners import scan_access_analyzer_enabled

    aa = _FakeSingleOperationClient("list_analyzers", error=_denied("ListAnalyzers"))
    with capture_refusals() as rec:
        assert scan_access_analyzer_enabled("us-east-1", aa) == []
    assert rec == {"access-analyzer:ListAnalyzers": 1}


def test_access_analyzer_throttling_raises():
    from security_scanner.scanners import scan_access_analyzer_enabled

    aa = _FakeSingleOperationClient("list_analyzers", error=_throttled("ListAnalyzers"))
    with capture_refusals():
        with pytest.raises(ClientError):
            scan_access_analyzer_enabled("us-east-1", aa)


def test_an_unused_access_only_analyzer_does_not_satisfy_the_check():
    """list_analyzers returns six types. ACCOUNT_UNUSED_ACCESS performs no external-access
    analysis at all, so counting it as "Access Analyzer is enabled" told the account it was
    watching for public and cross-account exposure when nothing was."""
    from security_scanner.scanners import scan_access_analyzer_enabled

    aa = _FakeSingleOperationClient(
        "list_analyzers",
        pages=[
            {"analyzers": [{"name": "unused", "status": "ACTIVE", "type": "ACCOUNT_UNUSED_ACCESS"}]}
        ],
    )
    findings = scan_access_analyzer_enabled("us-east-1", aa)
    assert [f.finding_id for f in findings] == ["sec-access-analyzer-not-enabled-us-east-1"]


def test_an_internal_access_only_analyzer_does_not_satisfy_the_check():
    from security_scanner.scanners import scan_access_analyzer_enabled

    aa = _FakeSingleOperationClient(
        "list_analyzers",
        pages=[
            {
                "analyzers": [
                    {"name": "internal", "status": "ACTIVE", "type": "ACCOUNT_INTERNAL_ACCESS"}
                ]
            }
        ],
    )
    findings = scan_access_analyzer_enabled("us-east-1", aa)
    assert [f.finding_id for f in findings] == ["sec-access-analyzer-not-enabled-us-east-1"]


def test_an_organization_analyzer_still_satisfies_the_check():
    """The negative control. ORGANIZATION is an external-access analyzer type and must keep
    counting, or the fix trades a false all-clear for a false positive."""
    from security_scanner.scanners import scan_access_analyzer_enabled

    aa = _FakeSingleOperationClient(
        "list_analyzers",
        pages=[{"analyzers": [{"name": "org", "status": "ACTIVE", "type": "ORGANIZATION"}]}],
    )
    assert scan_access_analyzer_enabled("us-east-1", aa) == []


def test_an_external_analyzer_beside_an_unused_access_one_still_satisfies_the_check():
    from security_scanner.scanners import scan_access_analyzer_enabled

    aa = _FakeSingleOperationClient(
        "list_analyzers",
        pages=[
            {
                "analyzers": [
                    {"name": "unused", "status": "ACTIVE", "type": "ACCOUNT_UNUSED_ACCESS"},
                    {"name": "live", "status": "ACTIVE", "type": "ACCOUNT"},
                ]
            }
        ],
    )
    assert scan_access_analyzer_enabled("us-east-1", aa) == []


# --- scan_guardduty_feature_coverage (#386) ------------------------------------------------------
#
# security-scanner's half of the security-pillar split: #378 removed the `GuardDuty.*` Security
# Hub control family from threat-scanner because detector configuration is this agent's lens, not
# threat-scanner's. This reads the detector directly, which is also why it works on an account
# that has GuardDuty but no Security Hub.


def test_every_superseded_feature_is_listed_in_optional_features():
    """A superseded key that `_OPTIONAL_FEATURES` never mentions makes its own exclusion
    unreachable dead code: the loop in `scan_guardduty_feature_coverage` only visits
    `_OPTIONAL_FEATURES`, so a key missing from that dict is never seen, never flagged, and
    `_SUPERSEDED_FEATURES` skipping it does nothing. The suppression would still work, just by
    absence instead of by the explicit skip, so nothing else in this file would fail and no
    behaviour would change; only the reasoning behind it would be gone with no signal that it
    used to be a decision.

    This lives in a test rather than a module-level assert. `detection.py` is imported at Lambda
    cold start, so an import-time failure here would take the whole function down, in every
    region, for a defect that changes no observable behaviour. That trade is inverted for the
    fleet's only daily agent.
    """
    from security_scanner.scanners.detection import _OPTIONAL_FEATURES, _SUPERSEDED_FEATURES

    assert _SUPERSEDED_FEATURES <= set(_OPTIONAL_FEATURES)


class _FakeGuardDutyDetector:
    """Serves list_detectors (paginated) and get_detector, which the scanner needs together: the
    detector id list, then that id's Features."""

    def __init__(self, detector_ids, detector=None):
        self._detector_ids = detector_ids
        self._detector = detector
        self.get_detector_calls = 0

    def get_paginator(self, name):
        assert name == "list_detectors"
        return _FakePaginator([{"DetectorIds": self._detector_ids}])

    def get_detector(self, DetectorId):
        self.get_detector_calls += 1
        return self._detector


def _gd_detector(features):
    return {"Status": "ENABLED", "Features": features}


def test_feature_coverage_flags_disabled_optional_sources():
    from security_scanner.scanners import scan_guardduty_feature_coverage

    gd = _FakeGuardDutyDetector(
        ["d1"],
        _gd_detector(
            [
                {"Name": "S3_DATA_EVENTS", "Status": "DISABLED"},
                {"Name": "EKS_AUDIT_LOGS", "Status": "ENABLED"},
            ]
        ),
    )
    findings = scan_guardduty_feature_coverage("us-east-1", gd)
    assert len(findings) == 1
    assert findings[0].finding_id == "sec-guardduty-features-us-east-1"
    assert findings[0].severity == "medium"
    # Exact equality, not membership. A membership check plus a "the enabled one is absent" check
    # cannot fail here: every value that can reach `disabled` comes from one of the two label
    # dicts, so no assertion phrased against the raw API name is reachable either way.
    assert findings[0].evidence.raw["disabled"] == ["S3 data event monitoring"]


def test_deprecated_eks_runtime_monitoring_is_ignored_when_runtime_monitoring_is_on():
    """The exact shape the live reference account is in: AWS replaced the standalone
    EKS_RUNTIME_MONITORING feature with RUNTIME_MONITORING plus its EKS_ADDON_MANAGEMENT
    sub-config, but still returns the old one, disabled, on migrated accounts. A naive scan of
    every DISABLED feature would report a gap that does not exist."""
    from security_scanner.scanners import scan_guardduty_feature_coverage

    gd = _FakeGuardDutyDetector(
        ["d1"],
        _gd_detector(
            [
                {
                    "Name": "EKS_RUNTIME_MONITORING",
                    "Status": "DISABLED",
                    "AdditionalConfiguration": [
                        {"Name": "EKS_ADDON_MANAGEMENT", "Status": "DISABLED"}
                    ],
                },
                {
                    "Name": "RUNTIME_MONITORING",
                    "Status": "ENABLED",
                    "AdditionalConfiguration": [
                        {"Name": "EKS_ADDON_MANAGEMENT", "Status": "ENABLED"},
                        {"Name": "ECS_FARGATE_AGENT_MANAGEMENT", "Status": "ENABLED"},
                        {"Name": "EC2_AGENT_MANAGEMENT", "Status": "ENABLED"},
                    ],
                },
            ]
        ),
    )
    assert scan_guardduty_feature_coverage("us-east-1", gd) == []


def test_runtime_sub_features_are_reported_when_runtime_monitoring_is_on():
    """Uses _FakeGuardDutyWithCoverage with no MANUAL cluster, since EKS_ADDON_MANAGEMENT
    disabled now resolves list_coverage before deciding this is a gap; an empty coverage list
    is the same "no manually managed cluster" answer the plain fake gave before that read
    existed."""
    from security_scanner.scanners import scan_guardduty_feature_coverage

    gd = _FakeGuardDutyWithCoverage(
        ["d1"],
        _gd_detector(
            [
                {
                    "Name": "RUNTIME_MONITORING",
                    "Status": "ENABLED",
                    "AdditionalConfiguration": [
                        {"Name": "EKS_ADDON_MANAGEMENT", "Status": "DISABLED"},
                        {"Name": "EC2_AGENT_MANAGEMENT", "Status": "DISABLED"},
                    ],
                }
            ]
        ),
        coverage=[],
    )
    findings = scan_guardduty_feature_coverage("us-east-1", gd)
    assert len(findings) == 1
    assert "EKS Runtime Monitoring" in findings[0].evidence.raw["disabled"]
    assert "EC2 Runtime Monitoring" in findings[0].evidence.raw["disabled"]


def test_a_sub_config_with_no_name_reads_as_a_gap_instead_of_crashing():
    """A malformed sub-config (no `Name`) must not append `None` to `disabled`: `sorted(set(...))`
    on a mix of `str` and `NoneType` raises `TypeError`, which would take the whole scanner down
    for one unrecognisable AdditionalConfiguration entry rather than just reporting it as a gap."""
    from security_scanner.scanners import scan_guardduty_feature_coverage

    gd = _FakeGuardDutyDetector(
        ["d1"],
        _gd_detector(
            [
                {
                    "Name": "RUNTIME_MONITORING",
                    "Status": "ENABLED",
                    "AdditionalConfiguration": [{"Status": "DISABLED"}],
                }
            ]
        ),
    )
    findings = scan_guardduty_feature_coverage("us-east-1", gd)
    assert len(findings) == 1
    assert findings[0].evidence.raw["disabled"] == ["an unrecognized sub-feature"]


def test_no_detector_produces_no_finding():
    """scan_guardduty_enabled, in this same agent, already owns the statement 'GuardDuty is
    off'. Reporting it here too would double-report it, which is distinct from the
    security-pillar carve-out: that carve-out is between threat-scanner and security-scanner,
    not within this file.

    Asserts `get_detector` was never called, not just that the result is `[]`: with no detector
    ids the `for detector_id in detector_ids` loop body never runs regardless of the early-return
    guard, so deleting `if not detector_ids: return []` would not fail this test on output alone.
    """
    from security_scanner.scanners import scan_guardduty_feature_coverage

    gd = _FakeGuardDutyDetector([], None)
    assert scan_guardduty_feature_coverage("us-east-1", gd) == []
    assert gd.get_detector_calls == 0


def test_all_features_enabled_produces_no_finding():
    from security_scanner.scanners import scan_guardduty_feature_coverage

    gd = _FakeGuardDutyDetector(
        ["d1"],
        _gd_detector(
            [
                {"Name": n, "Status": "ENABLED"}
                for n in (
                    "S3_DATA_EVENTS",
                    "EKS_AUDIT_LOGS",
                    "EBS_MALWARE_PROTECTION",
                    "RDS_LOGIN_EVENTS",
                    "LAMBDA_NETWORK_LOGS",
                )
            ]
        ),
    )
    assert scan_guardduty_feature_coverage("us-east-1", gd) == []


def test_runtime_monitoring_off_reports_the_parent_once_not_every_sub_agent():
    """With the parent disabled, the parent IS the gap. Descending into its per-workload agents
    would report one missing feature four times, in the count the title carries."""
    from security_scanner.scanners import scan_guardduty_feature_coverage

    gd = _FakeGuardDutyDetector(
        ["d1"],
        _gd_detector(
            [
                {
                    "Name": "RUNTIME_MONITORING",
                    "Status": "DISABLED",
                    "AdditionalConfiguration": [
                        {"Name": "EKS_ADDON_MANAGEMENT", "Status": "DISABLED"},
                        {"Name": "ECS_FARGATE_AGENT_MANAGEMENT", "Status": "DISABLED"},
                        {"Name": "EC2_AGENT_MANAGEMENT", "Status": "DISABLED"},
                    ],
                },
            ]
        ),
    )
    findings = scan_guardduty_feature_coverage("us-east-1", gd)
    assert findings[0].evidence.raw["disabled"] == ["Runtime Monitoring"]
    assert findings[0].title.startswith("1 GuardDuty detection feature(s)")


class _FakeGuardDutyWithCoverage(_FakeGuardDutyDetector):
    """Adds list_coverage, which the EKS manual-agent check reads."""

    def __init__(self, detector_ids, detector=None, coverage=None, coverage_error=None):
        super().__init__(detector_ids, detector)
        self._coverage = coverage or []
        self._coverage_error = coverage_error

    def get_paginator(self, name):
        if name == "list_coverage":
            if self._coverage_error is not None:
                return _RaisingPaginator(self._coverage_error)
            return _FakePaginator([{"Resources": self._coverage}])
        return super().get_paginator(name)


def _eks_coverage(management_type):
    return {"ResourceDetails": {"EksClusterDetails": {"ManagementType": management_type}}}


def _runtime_with_eks_addon(status):
    return _gd_detector(
        [
            {
                "Name": "RUNTIME_MONITORING",
                "Status": "ENABLED",
                "AdditionalConfiguration": [{"Name": "EKS_ADDON_MANAGEMENT", "Status": status}],
            }
        ]
    )


def test_a_manually_managed_eks_agent_is_not_a_gap():
    """AWS documents manual agent management as a supported alternative to the add-on, not a
    degraded state: ListCoverage reports such a cluster with ManagementType MANUAL and its
    runtime events still reach GuardDuty. EKS_ADDON_MANAGEMENT legitimately reads DISABLED
    forever on those accounts, so this was a finding no remediation could clear."""
    from security_scanner.scanners import scan_guardduty_feature_coverage

    gd = _FakeGuardDutyWithCoverage(
        ["d1"], _runtime_with_eks_addon("DISABLED"), coverage=[_eks_coverage("MANUAL")]
    )
    assert scan_guardduty_feature_coverage("us-east-1", gd) == []


def test_an_auto_managed_account_with_the_addon_off_is_still_a_gap():
    """The negative control. If no cluster manages its agent itself, the disabled add-on is a
    real coverage gap and must keep being reported."""
    from security_scanner.scanners import scan_guardduty_feature_coverage

    gd = _FakeGuardDutyWithCoverage(
        ["d1"], _runtime_with_eks_addon("DISABLED"), coverage=[_eks_coverage("AUTO_MANAGED")]
    )
    findings = scan_guardduty_feature_coverage("us-east-1", gd)
    assert findings[0].evidence.raw["disabled"] == ["EKS Runtime Monitoring"]


def test_an_account_with_no_eks_coverage_at_all_is_still_a_gap():
    from security_scanner.scanners import scan_guardduty_feature_coverage

    gd = _FakeGuardDutyWithCoverage(["d1"], _runtime_with_eks_addon("DISABLED"), coverage=[])
    findings = scan_guardduty_feature_coverage("us-east-1", gd)
    assert findings[0].evidence.raw["disabled"] == ["EKS Runtime Monitoring"]


def test_a_refused_coverage_read_keeps_the_pre_fix_behaviour_and_records_it():
    """Fails soft on the finding: the gap is still reported. But the refusal is recorded, so
    the check reads as not fully verified instead of passing on a read it never made."""
    from security_scanner.scanners import scan_guardduty_feature_coverage

    error = _denied("ListCoverage")
    gd = _FakeGuardDutyWithCoverage(
        ["d1"], _runtime_with_eks_addon("DISABLED"), coverage_error=error
    )
    with capture_refusals() as rec:
        findings = scan_guardduty_feature_coverage("us-east-1", gd)
    assert findings[0].evidence.raw["disabled"] == ["EKS Runtime Monitoring"]
    assert rec == {"guardduty:ListCoverage": 1}


def test_a_throttled_coverage_read_raises():
    from security_scanner.scanners import scan_guardduty_feature_coverage

    gd = _FakeGuardDutyWithCoverage(
        ["d1"], _runtime_with_eks_addon("DISABLED"), coverage_error=_throttled("ListCoverage")
    )
    with capture_refusals():
        with pytest.raises(ClientError):
            scan_guardduty_feature_coverage("us-east-1", gd)


def test_coverage_is_not_read_when_the_addon_is_enabled():
    """The extra call must only happen on the branch that needs it, so a healthy account pays
    nothing for this fix."""
    from security_scanner.scanners import scan_guardduty_feature_coverage

    class _NoCoverage(_FakeGuardDutyWithCoverage):
        def get_paginator(self, name):
            if name == "list_coverage":
                raise AssertionError("list_coverage must not be called when the add-on is on")
            return super().get_paginator(name)

    gd = _NoCoverage(["d1"], _runtime_with_eks_addon("ENABLED"))
    assert scan_guardduty_feature_coverage("us-east-1", gd) == []


def test_a_refused_list_detectors_records_the_action_and_reports_nothing():
    from security_scanner.scanners import scan_guardduty_feature_coverage

    gd = _FakeSingleOperationClient("list_detectors", error=_denied("ListDetectors"))
    with capture_refusals() as rec:
        assert scan_guardduty_feature_coverage("us-east-1", gd) == []
    assert rec == {"guardduty:ListDetectors": 1}


def test_a_throttled_list_detectors_raises_in_feature_coverage():
    from security_scanner.scanners import scan_guardduty_feature_coverage

    gd = _FakeSingleOperationClient("list_detectors", error=_throttled("ListDetectors"))
    with capture_refusals():
        with pytest.raises(ClientError):
            scan_guardduty_feature_coverage("us-east-1", gd)


def test_the_finding_is_not_severity_pinned():
    """It must stay reviewable so org context can move it. A pinned tag would keep it at the
    scanner's severity and bypass the review entirely."""
    from opsybots_agents.output_contract import SEVERITY_PINNED_TAGS
    from security_scanner.scanners import scan_guardduty_feature_coverage

    gd = _FakeGuardDutyDetector(
        ["d1"], _gd_detector([{"Name": "S3_DATA_EVENTS", "Status": "DISABLED"}])
    )
    # Read the live contract rather than restating it: a tag added to SEVERITY_PINNED_TAGS later
    # that this finding happens to carry must fail here, not pass against a stale copy.
    tags = set(scan_guardduty_feature_coverage("us-east-1", gd)[0].tags)
    assert not tags & SEVERITY_PINNED_TAGS


def test_it_sets_no_signal_this_agent_bumps_on():
    """sec-guardduty-not-enabled is `high` AND sets compliance_signal, which SIGNAL_BUMPS lifts to
    critical. A partially configured detector must not reach that."""
    from opsybots_agents.output_contract import SIGNAL_BUMPS
    from security_scanner.scanners import scan_guardduty_feature_coverage

    gd = _FakeGuardDutyDetector(
        ["d1"], _gd_detector([{"Name": "S3_DATA_EVENTS", "Status": "DISABLED"}])
    )
    metadata = scan_guardduty_feature_coverage("us-east-1", gd)[0].metadata or {}
    # Against every signal the contract bumps this agent on, not just the one in mind today.
    assert not [key for key in SIGNAL_BUMPS["security-scanner"][0] if metadata.get(key)]


# --- scan_config_recorder_status (#298) --------------------------------------------------------
#
# No coverage before this. Every branch below decides whether a compliance-signalled finding
# reaches a customer, and the "recorder exists but is broken" path is the one a review cannot
# eyeball, because it depends on joining two API responses by recorder name.


class _FakeConfig:
    def __init__(self, recorders, statuses=None, error=None):
        self._recorders = recorders
        self._statuses = statuses if statuses is not None else []
        self._error = error

    def describe_configuration_recorders(self):
        if self._error:
            raise self._error
        return {"ConfigurationRecorders": self._recorders}

    def describe_configuration_recorder_status(self):
        if self._error:
            raise self._error
        return {"ConfigurationRecordersStatus": self._statuses}


def _recorder(name="default", all_supported=True):
    return {"name": name, "recordingGroup": {"allSupported": all_supported}}


def _status(name="default", recording=True, last_status="SUCCESS"):
    return {"name": name, "recording": recording, "lastStatus": last_status}


def test_config_with_no_recorder_at_all_is_flagged():
    from security_scanner.scanners import scan_config_recorder_status

    findings = scan_config_recorder_status("us-east-1", _FakeConfig([]))

    assert [f.finding_id for f in findings] == ["sec-config-not-enabled-us-east-1"]
    assert findings[0].severity == "medium"
    assert findings[0].metadata["compliance_signal"] is True


def test_config_healthy_recorder_produces_nothing():
    from security_scanner.scanners import scan_config_recorder_status

    cfg = _FakeConfig([_recorder()], [_status()])

    assert scan_config_recorder_status("us-east-1", cfg) == []


def test_config_recorder_that_is_not_recording_is_flagged():
    from security_scanner.scanners import scan_config_recorder_status

    cfg = _FakeConfig([_recorder()], [_status(recording=False)])

    findings = scan_config_recorder_status("us-east-1", cfg)

    assert [f.finding_id for f in findings] == ["sec-config-recorder-issues-us-east-1"]
    assert findings[0].evidence.raw[0]["problems"] == ["not_recording"]


def test_config_recorder_with_a_failed_last_status_is_flagged():
    from security_scanner.scanners import scan_config_recorder_status

    cfg = _FakeConfig([_recorder()], [_status(last_status="FAILURE")])

    findings = scan_config_recorder_status("us-east-1", cfg)

    assert findings[0].evidence.raw[0]["problems"] == ["last_status=FAILURE"]


def test_config_pending_and_absent_last_status_are_not_problems():
    """PENDING is a recorder that has not reported yet, not a broken one. Flagging it would
    make a freshly-enabled recorder look like a compliance gap."""
    from security_scanner.scanners import scan_config_recorder_status

    assert (
        scan_config_recorder_status(
            "us-1", _FakeConfig([_recorder()], [_status(last_status="PENDING")])
        )
        == []
    )
    assert (
        scan_config_recorder_status("us-1", _FakeConfig([_recorder()], [_status(last_status=None)]))
        == []
    )


def test_config_last_status_is_read_without_regard_to_case():
    """#931: AWS documents `lastStatus` two ways. The API reference and botocore's model give
    `Pending | Success | Failure | NotApplicable`, while the CLI reference's example output shows
    `SUCCESS`. Comparing in one case only would report every healthy recorder as broken if the
    live answer is the other, so both spellings of a healthy status must read as healthy."""
    from security_scanner.scanners import scan_config_recorder_status

    for healthy in ("Success", "Pending", "SUCCESS", "PENDING", "success"):
        cfg = _FakeConfig([_recorder()], [_status(last_status=healthy)])
        assert scan_config_recorder_status("us-east-1", cfg) == [], healthy


def test_config_title_case_failure_is_still_flagged_as_aws_reported_it():
    from security_scanner.scanners import scan_config_recorder_status

    cfg = _FakeConfig([_recorder()], [_status(last_status="Failure")])

    findings = scan_config_recorder_status("us-east-1", cfg)

    assert findings[0].evidence.raw[0]["problems"] == ["last_status=Failure"]


def test_config_not_applicable_status_is_still_flagged():
    """AWS documents `NotApplicable` without saying what it means, so it keeps the behavior it
    had before #931 (anything not known to be healthy is reported) rather than gaining a meaning
    nobody has observed."""
    from security_scanner.scanners import scan_config_recorder_status

    cfg = _FakeConfig([_recorder()], [_status(last_status="NotApplicable")])

    findings = scan_config_recorder_status("us-east-1", cfg)

    assert findings[0].evidence.raw[0]["problems"] == ["last_status=NotApplicable"]


def test_config_recorder_not_recording_all_types_is_flagged():
    from security_scanner.scanners import scan_config_recorder_status

    cfg = _FakeConfig([_recorder(all_supported=False)], [_status()])

    findings = scan_config_recorder_status("us-east-1", cfg)

    assert findings[0].evidence.raw[0]["problems"] == ["not_all_supported"]


def test_config_status_is_joined_to_its_recorder_by_name():
    """Two recorders, and only the second is broken. A join that ignored the name would read
    the first recorder's healthy status for both and report nothing."""
    from security_scanner.scanners import scan_config_recorder_status

    cfg = _FakeConfig(
        [_recorder("healthy"), _recorder("broken")],
        [_status("healthy"), _status("broken", recording=False)],
    )

    findings = scan_config_recorder_status("us-east-1", cfg)

    assert findings[0].resource.ids == ["broken"]


def test_config_recorder_with_no_matching_status_row_is_flagged():
    """`next(..., {})` means an absent status reads as not recording, which is the safe
    direction: a recorder AWS reports nothing about is not evidence of coverage."""
    from security_scanner.scanners import scan_config_recorder_status

    cfg = _FakeConfig([_recorder("orphan")], [])

    findings = scan_config_recorder_status("us-east-1", cfg)

    assert findings[0].resource.ids == ["orphan"]


class _FakeConfigFailingStatus(_FakeConfig):
    def __init__(self, error):
        super().__init__([_recorder()])
        self._status_error = error

    def describe_configuration_recorder_status(self):
        raise self._status_error


def test_config_refused_recorder_read_records_the_action_and_reports_nothing():
    from security_scanner.scanners import scan_config_recorder_status

    err = _denied("DescribeConfigurationRecorders")
    with capture_refusals() as rec:
        assert scan_config_recorder_status("us-east-1", _FakeConfig([], error=err)) == []
    assert rec == {"config:DescribeConfigurationRecorders": 1}


def test_config_refused_status_read_records_the_action_and_reports_nothing():
    from security_scanner.scanners import scan_config_recorder_status

    cfg = _FakeConfigFailingStatus(_denied("DescribeConfigurationRecorderStatus"))
    with capture_refusals() as rec:
        assert scan_config_recorder_status("us-east-1", cfg) == []
    assert rec == {"config:DescribeConfigurationRecorderStatus": 1}


def test_config_throttling_raises_on_either_read():
    from security_scanner.scanners import scan_config_recorder_status

    with capture_refusals():
        with pytest.raises(ClientError):
            scan_config_recorder_status(
                "us-east-1", _FakeConfig([], error=_throttled("DescribeConfigurationRecorders"))
            )
        with pytest.raises(ClientError):
            scan_config_recorder_status(
                "us-east-1",
                _FakeConfigFailingStatus(_throttled("DescribeConfigurationRecorderStatus")),
            )


# --- scan_detection_coverage_map ---------------------------------------------------------------


def test_coverage_map_unions_every_region_it_was_given():
    """Each input dict comes from a different per-region scanner, and a region missing from
    one of them still has to appear in the map, or the attestation silently omits it."""
    from security_scanner.scanners import scan_detection_coverage_map

    findings = scan_detection_coverage_map(
        cloudtrail_by_region={"us-east-1": 1},
        guardduty_by_region={"us-west-2": 1},
        config_by_region={"eu-west-1": "ok"},
        flow_logs_by_region={"ap-south-1": {"covered": 2}},
        access_analyzer_by_region={"sa-east-1": 1},
    )

    assert findings[0].resource.ids == [
        "ap-south-1",
        "eu-west-1",
        "sa-east-1",
        "us-east-1",
        "us-west-2",
    ]
    assert findings[0].title == "Detection coverage map across 5 region(s)"


def test_coverage_map_defaults_a_region_missing_from_one_source():
    from security_scanner.scanners import scan_detection_coverage_map

    findings = scan_detection_coverage_map(
        cloudtrail_by_region={"us-east-1": 2},
        guardduty_by_region={},
        config_by_region={},
        flow_logs_by_region={},
        access_analyzer_by_region={},
    )

    row = findings[0].evidence.raw[0]
    assert row == {
        "region": "us-east-1",
        "cloudtrail_trails": 2,
        "guardduty_detectors": 0,
        "config_recorder_status": "missing",
        "flow_logs_coverage": {},
        "access_analyzers_active": 0,
    }


def test_coverage_map_is_informational_and_never_actionable():
    """It is an inventory row, not a defect. If it ever stopped being info severity it would
    start inflating the account's severity counts every single run."""
    from security_scanner.scanners import scan_detection_coverage_map

    findings = scan_detection_coverage_map(
        cloudtrail_by_region={"us-east-1": 1},
        guardduty_by_region={},
        config_by_region={},
        flow_logs_by_region={},
        access_analyzer_by_region={},
    )

    assert findings[0].severity == "info"
    assert findings[0].recommendation.action_type == "informational"
    assert findings[0].resource.region is None
