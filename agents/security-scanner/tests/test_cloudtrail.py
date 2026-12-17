# SPDX-License-Identifier: BUSL-1.1
import pytest
from botocore.exceptions import ClientError

from security_scanner.scanners import scan_cloudtrail_posture

_TRAIL_ARN = "arn:aws:cloudtrail:us-east-1:111:trail/org-trail"


def test_cloudtrail_posture_runs_only_in_us_east_1():
    class _CT:
        def describe_trails(self, **_):
            raise AssertionError("should not be called outside us-east-1")

    assert scan_cloudtrail_posture("us-west-2", _CT()) == []


class _FakeCT:
    def __init__(
        self,
        trails,
        logging=True,
        selectors=None,
        trail_status_error=None,
        event_selectors_error=None,
    ):
        self._trails = trails
        self._logging = logging  # bool, or dict name -> bool
        self._selectors = selectors or {}
        self._trail_status_error = trail_status_error
        self._event_selectors_error = event_selectors_error

    def describe_trails(self, **_):
        return {"trailList": self._trails}

    def get_trail_status(self, Name):
        if self._trail_status_error is not None:
            raise self._trail_status_error
        value = self._logging
        if isinstance(value, dict):
            value = value.get(Name, True)
        return {"IsLogging": value}

    def get_event_selectors(self, TrailName):
        if self._event_selectors_error is not None:
            raise self._event_selectors_error
        return self._selectors.get(TrailName, {})


def _healthy_trail(name="org-trail"):
    """Configured exactly as the posture check wants: validation, KMS and CW Logs all set."""
    return {
        "Name": name,
        "TrailARN": _TRAIL_ARN,
        "IsMultiRegionTrail": True,
        "LogFileValidationEnabled": True,
        "KmsKeyId": "arn:aws:kms:us-east-1:111:key/abc",
        "CloudWatchLogsLogGroupArn": "arn:aws:logs:us-east-1:111:log-group:ct",
    }


def _all_management_events():
    return {"EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "All"}]}


def _ids(findings):
    return {f.finding_id: f for f in findings}


def _single_region_trail(name):
    return {
        "Name": name,
        "TrailARN": f"arn:aws:cloudtrail:us-east-1:111:trail/{name}",
        "IsMultiRegionTrail": False,
    }


@pytest.mark.parametrize("single_region", [0, 1, 2])
def test_no_multiregion_evidence_counts_the_trails_that_do_exist(single_region):
    """#932: the finding fires when no trail is MULTI-region, so an account with single-region
    trails must not be told it has no trails at all."""
    ct = _FakeCT([_single_region_trail(f"t{i}") for i in range(single_region)])

    (finding,) = scan_cloudtrail_posture("us-east-1", ct)

    assert finding.finding_id == "sec-cloudtrail-no-multiregion-us-east-1"
    assert finding.evidence.raw == {"trail_count": single_region, "multi_region_count": 0}


def test_a_fully_configured_and_logging_trail_produces_nothing():
    ct = _FakeCT([_healthy_trail()], logging=True, selectors={_TRAIL_ARN: _all_management_events()})
    assert scan_cloudtrail_posture("us-east-1", ct) == []


def test_a_configured_but_stopped_trail_is_flagged_high():
    """A stopped trail is arguably worse than no trail: it looks correct on every dashboard
    that reads describe_trails alone, which is what this scanner did."""
    ct = _FakeCT(
        [_healthy_trail()], logging=False, selectors={_TRAIL_ARN: _all_management_events()}
    )
    by_id = _ids(scan_cloudtrail_posture("us-east-1", ct))
    assert "sec-cloudtrail-not-logging-us-east-1" in by_id
    finding = by_id["sec-cloudtrail-not-logging-us-east-1"]
    assert finding.severity == "high"
    assert finding.resource.ids == ["org-trail"]


def test_a_write_only_trail_is_reported_on_the_posture_finding():
    """Switching a trail to WriteOnly to control CloudWatch Logs ingestion cost is a
    deliberate, documented pattern, and it kept all three configuration controls satisfied."""
    selectors = {
        _TRAIL_ARN: {
            "EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "WriteOnly"}]
        }
    }
    ct = _FakeCT([_healthy_trail()], logging=True, selectors=selectors)
    by_id = _ids(scan_cloudtrail_posture("us-east-1", ct))
    assert "sec-cloudtrail-posture-us-east-1" in by_id
    issues = by_id["sec-cloudtrail-posture-us-east-1"].evidence.raw[0]["issues"]
    assert "management_events_WriteOnly_only" in issues


def test_an_advanced_selector_restricted_to_writes_is_also_reported():
    """AWS defaults NEW trails to AdvancedEventSelectors, which express the same restriction
    as a readOnly field selector rather than as ReadWriteType, so reading only the classic
    shape would miss every recently-created trail."""
    selectors = {
        _TRAIL_ARN: {
            "AdvancedEventSelectors": [
                {
                    "Name": "Management events",
                    "FieldSelectors": [
                        {"Field": "eventCategory", "Equals": ["Management"]},
                        {"Field": "readOnly", "Equals": ["false"]},
                    ],
                }
            ]
        }
    }
    ct = _FakeCT([_healthy_trail()], logging=True, selectors=selectors)
    by_id = _ids(scan_cloudtrail_posture("us-east-1", ct))
    assert (
        "management_events_WriteOnly_only"
        in (by_id["sec-cloudtrail-posture-us-east-1"].evidence.raw[0]["issues"])
    )


def test_an_advanced_selector_covering_all_management_events_is_clean():
    """The negative control for the advanced shape: no readOnly field selector means the
    trail logs both directions, which is what AWS's default new-trail configuration does."""
    selectors = {
        _TRAIL_ARN: {
            "AdvancedEventSelectors": [
                {
                    "Name": "Management events",
                    "FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}],
                }
            ]
        }
    }
    ct = _FakeCT([_healthy_trail()], logging=True, selectors=selectors)
    assert scan_cloudtrail_posture("us-east-1", ct) == []


def test_an_unreadable_selector_is_not_reported_as_narrowed():
    """An empty response means the trail declares no management selector this role can read,
    which is not evidence of narrowing. Inventing an issue from a failed read is the same
    fabrication L7 fixes in iam-auditor."""
    ct = _FakeCT([_healthy_trail()], logging=True, selectors={})
    assert scan_cloudtrail_posture("us-east-1", ct) == []


def test_a_failed_trail_status_read_propagates_instead_of_reading_clean():
    """The false all-clear this task exists to remove. Swallowing a ClientError here and
    continuing made an unreadable trail indistinguishable from a verified-healthy one: no
    finding, no error, and the run still read success. If this regresses, a trail that is
    actually STOPPED reads clean whenever its status read is denied or throttled, which is
    worse than the bare gap LD9 fixed since it looks like the check ran and passed."""
    error = ClientError(
        {"Error": {"Code": "ThrottlingException", "Message": "x"}}, "GetTrailStatus"
    )
    ct = _FakeCT([_healthy_trail()], trail_status_error=error)
    with pytest.raises(ClientError):
        scan_cloudtrail_posture("us-east-1", ct)


def test_a_failed_event_selectors_read_propagates_instead_of_reading_clean():
    """Same shape as the trail-status case, for the other new read. If this regresses, a trail
    actually narrowed to WriteOnly reads clean whenever its selector read is denied or
    throttled, and the run still reports success with nothing to show for it."""
    error = ClientError(
        {"Error": {"Code": "ThrottlingException", "Message": "x"}}, "GetEventSelectors"
    )
    ct = _FakeCT([_healthy_trail()], event_selectors_error=error)
    with pytest.raises(ClientError):
        scan_cloudtrail_posture("us-east-1", ct)


class _CTDescribeFails:
    def __init__(self, error):
        self._error = error

    def describe_trails(self, **_):
        raise self._error


def _run_cloudtrail(ct):
    from opsybots_agents.scanning import PlannedScan, run_scan

    return run_scan(
        PlannedScan(
            "cloudtrail_posture", "detection", lambda: scan_cloudtrail_posture("us-east-1", ct)
        )
    )


def test_a_refused_describe_trails_writes_no_finding_and_records_the_action():
    error = ClientError(
        {
            "Error": {
                "Code": "AccessDeniedException",
                "Message": "User: arn:aws:sts::123456789012:assumed-role/scan/s is not "
                "authorized to perform: cloudtrail:DescribeTrails on resource: *",
            }
        },
        "DescribeTrails",
    )
    res = _run_cloudtrail(_CTDescribeFails(error))
    assert res.findings == []
    assert res.error is None
    assert res.unread == {"cloudtrail:DescribeTrails": 1}


def test_a_throttled_describe_trails_is_a_scanner_error_not_a_finding():
    error = ClientError(
        {"Error": {"Code": "ThrottlingException", "Message": "x"}}, "DescribeTrails"
    )
    res = _run_cloudtrail(_CTDescribeFails(error))
    assert res.findings == []
    assert res.error_kind == "ClientError"
    assert res.unread == {}
