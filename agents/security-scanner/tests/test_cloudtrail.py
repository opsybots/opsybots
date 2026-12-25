# SPDX-License-Identifier: Apache-2.0
import pytest
from botocore.exceptions import ClientError

from security_scanner.scanners import scan_cloudtrail_posture

_ACCOUNT = "111"
_MANAGEMENT_ACCOUNT = "222"
_TRAIL_ARN = "arn:aws:cloudtrail:us-east-1:111:trail/org-trail"
_ORG_TRAIL_ARN = "arn:aws:cloudtrail:us-east-1:222:trail/management-events"


def test_cloudtrail_posture_runs_only_in_us_east_1():
    class _CT:
        def describe_trails(self, **_):
            raise AssertionError("should not be called outside us-east-1")

    assert scan_cloudtrail_posture("us-west-2", _CT(), _ACCOUNT) == []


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

    (finding,) = scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT)

    assert finding.finding_id == "sec-cloudtrail-no-multiregion-us-east-1"
    assert finding.evidence.raw == {"trail_count": single_region, "multi_region_count": 0}


def test_a_fully_configured_and_logging_trail_produces_nothing():
    ct = _FakeCT([_healthy_trail()], logging=True, selectors={_TRAIL_ARN: _all_management_events()})
    assert scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT) == []


def test_a_configured_but_stopped_trail_is_flagged_high():
    """A stopped trail is arguably worse than no trail: it looks correct on every dashboard
    that reads describe_trails alone, which is what this scanner did."""
    ct = _FakeCT(
        [_healthy_trail()], logging=False, selectors={_TRAIL_ARN: _all_management_events()}
    )
    by_id = _ids(scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT))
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
    by_id = _ids(scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT))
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
    by_id = _ids(scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT))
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
    assert scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT) == []


def test_an_unreadable_selector_is_not_reported_as_narrowed():
    """An empty response means the trail declares no management selector this role can read,
    which is not evidence of narrowing. Inventing an issue from a failed read is the same
    fabrication L7 fixes in iam-auditor."""
    ct = _FakeCT([_healthy_trail()], logging=True, selectors={})
    assert scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT) == []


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
        scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT)


def test_a_failed_event_selectors_read_propagates_instead_of_reading_clean():
    """Same shape as the trail-status case, for the other new read. If this regresses, a trail
    actually narrowed to WriteOnly reads clean whenever its selector read is denied or
    throttled, and the run still reports success with nothing to show for it."""
    error = ClientError(
        {"Error": {"Code": "ThrottlingException", "Message": "x"}}, "GetEventSelectors"
    )
    ct = _FakeCT([_healthy_trail()], event_selectors_error=error)
    with pytest.raises(ClientError):
        scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT)


def _organization_trail(**overrides):
    """An organization trail as a member account sees it: listed beside its own, under the
    management account's ARN, with none of the three controls set."""
    return {
        "Name": "management-events",
        "TrailARN": _ORG_TRAIL_ARN,
        "IsMultiRegionTrail": True,
        "IsOrganizationTrail": True,
        "LogFileValidationEnabled": False,
        **overrides,
    }


def _records(read_write_type):
    return {"EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": read_write_type}]}


_COPY_CHARGE = "charges for every further copy"


def test_a_write_only_trail_is_no_gap_when_the_organization_trail_records_reads():
    """The account cannot change the organization trail, and widening its own trail would buy a
    second copy of reads that are already recorded."""
    ct = _FakeCT(
        [_organization_trail(), _healthy_trail()],
        selectors={_ORG_TRAIL_ARN: _records("All"), _TRAIL_ARN: _records("WriteOnly")},
    )
    assert scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT) == []


def test_an_organization_trail_the_account_relies_on_names_who_can_change_it():
    ct = _FakeCT([_organization_trail()], selectors={_ORG_TRAIL_ARN: _records("All")})

    (finding,) = scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT)

    assert finding.finding_id == "sec-cloudtrail-posture-us-east-1"
    assert finding.evidence.raw == [
        {
            "name": "management-events",
            "issues": [
                "log_file_validation_disabled",
                "not_kms_encrypted",
                "no_cwlogs_integration",
            ],
            "owner_account": "222",
        }
    ]
    # The review rewrites the recommendation and never the description, so both carry it.
    assert "owned by account 222" in finding.description
    assert "delegated administrator" in finding.description
    assert "account 222" in finding.recommendation.summary
    assert "update-trail" not in finding.recommendation.summary
    # The obvious way round it, a trail of the account's own, is a copy it pays for.
    assert _COPY_CHARGE in finding.description


def test_the_management_account_is_told_to_change_its_own_organization_trail():
    ct = _FakeCT([_organization_trail()], selectors={_ORG_TRAIL_ARN: _records("All")})

    (finding,) = scan_cloudtrail_posture("us-east-1", ct, _MANAGEMENT_ACCOUNT)

    assert "update-trail" in finding.recommendation.summary
    assert "owner_account" not in finding.evidence.raw[0]
    assert "owned by" not in finding.description


def test_the_advice_names_only_the_controls_that_are_missing():
    """The old text listed every control whatever was missing, so a trail short of one KMS key
    was also told to go back to recording all events."""
    trail = {**_healthy_trail(), "KmsKeyId": None}
    ct = _FakeCT(
        [_organization_trail(), trail],
        selectors={_ORG_TRAIL_ARN: _records("All"), _TRAIL_ARN: _records("WriteOnly")},
    )
    (finding,) = scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT)

    assert finding.evidence.raw == [{"name": "org-trail", "issues": ["not_kms_encrypted"]}]
    assert finding.recommendation.warning is None  # no selector to set, so nothing to lose
    summary = finding.recommendation.summary
    assert "KMS" in summary
    assert "validation" not in summary and "CloudWatch" not in summary
    assert "selector" not in summary


def test_the_description_names_only_the_controls_that_are_missing():
    """The review writes its advice from the description. One that listed every control had two
    real reviews in three tell an account to turn on validation and KMS encryption that it had."""
    ct = _FakeCT([_healthy_trail()], selectors={_TRAIL_ARN: _records("WriteOnly")})
    [narrowed] = scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT)
    assert "lack a record of read management events." in narrowed.description
    for held in ("log file validation", "KMS", "CIS", "queryable"):
        assert held not in narrowed.description

    ct = _FakeCT([{**_healthy_trail(), "KmsKeyId": None}])
    [unencrypted] = scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT)
    assert "lack encryption with a KMS key." in unencrypted.description
    assert "(3.5)" in unencrypted.description
    for held in ("log file validation", "(3.2)", "CloudWatch Logs", "management events"):
        assert held not in unencrypted.description


def test_a_gap_in_reads_names_the_charge_for_a_second_copy():
    ct = _FakeCT([_healthy_trail()], selectors={_TRAIL_ARN: _records("WriteOnly")})

    (finding,) = scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT)

    assert "records read management events" in finding.description
    assert _COPY_CHARGE in finding.description
    assert "one trail" in finding.recommendation.summary
    assert "charges" in finding.recommendation.summary
    assert "KMS" not in finding.recommendation.summary


@pytest.mark.parametrize(
    "other, logging",
    [
        pytest.param(_organization_trail(), {_ORG_TRAIL_ARN: False}, id="stopped"),
        pytest.param(_organization_trail(IsMultiRegionTrail=False), True, id="one Region only"),
    ],
)
def test_reads_recorded_nowhere_or_in_one_region_are_still_a_gap(other, logging):
    ct = _FakeCT(
        [other, _healthy_trail()],
        logging=logging,
        selectors={_ORG_TRAIL_ARN: _records("All"), _TRAIL_ARN: _records("WriteOnly")},
    )
    (finding,) = scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT)
    assert finding.evidence.raw == [
        {"name": "org-trail", "issues": ["management_events_WriteOnly_only"]}
    ]


def test_reads_on_one_trail_and_writes_on_another_are_a_complete_record():
    reads = {**_healthy_trail("reads"), "TrailARN": f"{_TRAIL_ARN}-reads"}
    ct = _FakeCT(
        [_healthy_trail(), reads],
        selectors={
            _TRAIL_ARN: _records("WriteOnly"),
            f"{_TRAIL_ARN}-reads": _records("ReadOnly"),
        },
    )
    assert scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT) == []


def test_one_trail_with_a_read_selector_and_a_write_selector_is_a_complete_record():
    def advanced(read_only):
        return {
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Management"]},
                {"Field": "readOnly", "Equals": [read_only]},
            ]
        }

    selectors = {"AdvancedEventSelectors": [advanced("true"), advanced("false")]}
    ct = _FakeCT([_healthy_trail()], selectors={_TRAIL_ARN: selectors})
    assert scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT) == []


def test_a_stopped_trail_that_records_everything_is_not_called_narrowed():
    stopped = {**_healthy_trail("stopped"), "TrailARN": f"{_TRAIL_ARN}-stopped"}
    ct = _FakeCT(
        [_healthy_trail(), stopped],
        logging={f"{_TRAIL_ARN}-stopped": False},
        selectors={_TRAIL_ARN: _records("WriteOnly"), f"{_TRAIL_ARN}-stopped": _records("All")},
    )
    by_id = _ids(scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT))
    assert by_id["sec-cloudtrail-posture-us-east-1"].evidence.raw == [
        {"name": "org-trail", "issues": ["management_events_WriteOnly_only"]}
    ]


def test_a_stopped_organization_trail_is_left_out_when_the_account_has_its_own_record():
    ct = _FakeCT(
        [_organization_trail(), _healthy_trail()],
        logging={_ORG_TRAIL_ARN: False},
        selectors={_ORG_TRAIL_ARN: _records("All"), _TRAIL_ARN: _records("All")},
    )
    assert scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT) == []


def test_a_stopped_organization_trail_is_restarted_by_the_account_that_owns_it():
    ct = _FakeCT(
        [_organization_trail()], logging=False, selectors={_ORG_TRAIL_ARN: _records("All")}
    )
    finding = _ids(scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT))[
        "sec-cloudtrail-not-logging-us-east-1"
    ]
    assert finding.severity == "high"
    assert "owned by account 222" in finding.description
    assert "account 222" in finding.recommendation.summary
    assert "start-logging --name" not in finding.recommendation.summary


def test_restarting_a_trail_beside_one_that_is_logging_names_the_charge():
    """Still high: someone stopped it. But the account's activity IS being recorded, and
    restarting the trail buys another copy of it."""
    ct = _FakeCT(
        [_organization_trail(), _healthy_trail()],
        logging={_TRAIL_ARN: False},
        selectors={_ORG_TRAIL_ARN: _records("All"), _TRAIL_ARN: _records("All")},
    )
    finding = _ids(scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT))[
        "sec-cloudtrail-not-logging-us-east-1"
    ]
    assert finding.resource.ids == ["org-trail"]
    assert finding.severity == "high"
    assert "no API activity" not in finding.description
    assert _COPY_CHARGE in finding.description
    assert "charges" in finding.recommendation.summary


def test_own_and_organization_trails_in_one_finding_each_get_their_own_advice():
    """With its own trail stopped, the account relies on the organization trail as well."""
    own = {**_healthy_trail(), "LogFileValidationEnabled": False}
    ct = _FakeCT(
        [_organization_trail(KmsKeyId="arn:aws:kms:us-east-1:222:key/abc"), own],
        logging={_TRAIL_ARN: False},
        selectors={_ORG_TRAIL_ARN: _records("All"), _TRAIL_ARN: _records("All")},
    )
    finding = _ids(scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT))[
        "sec-cloudtrail-posture-us-east-1"
    ]
    assert finding.resource.ids == ["management-events", "org-trail"]
    own_advice, other_advice = finding.recommendation.summary.split("Ask account 222")
    assert "update-trail" in own_advice and "org-trail" in own_advice
    assert "log file validation" in own_advice and "CloudWatch" not in own_advice
    assert "management-events" in other_advice and "CloudWatch Logs" in other_advice


_NO_MULTIREGION = "sec-cloudtrail-no-multiregion-us-east-1"
_DATA_ARN = "arn:aws:cloudtrail:us-east-1:111:trail/data-events"


def _data_events_trail(**overrides):
    return {**_healthy_trail("data-events"), "TrailARN": _DATA_ARN, **overrides}


def _advanced(*selectors):
    """Each argument is one advanced selector, as {field: Equals values}."""
    return {
        "AdvancedEventSelectors": [
            {"FieldSelectors": [{"Field": f, "Equals": v} for f, v in fields.items()]}
            for fields in selectors
        ]
    }


_S3_DATA = {"eventCategory": ["Data"], "resources.type": ["AWS::S3::Object"]}
_CLASSIC_S3_DATA = {
    "ReadWriteType": "All",
    "IncludeManagementEvents": False,
    "DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3"]}],
    "ExcludeManagementEventSources": [],
}
_DATA_ONLY = _advanced(_S3_DATA)


@pytest.mark.parametrize(
    "selectors",
    [
        pytest.param({"EventSelectors": [_CLASSIC_S3_DATA]}, id="classic"),
        pytest.param(_DATA_ONLY, id="advanced data events"),
        pytest.param(
            _advanced({"eventCategory": ["NetworkActivity"], "eventSource": ["kms.amazonaws.com"]}),
            id="advanced network activity events",
        ),
    ],
)
def test_a_trail_that_records_no_management_events_is_no_audit_record(selectors):
    """Validation, KMS and CloudWatch Logs were all set and the trail was logging, so the check
    passed an account whose API activity nothing records. It is graded like an account with no
    multi-region trail, because it is left with the same 90-day Event history."""
    ct = _FakeCT([_data_events_trail()], selectors={_DATA_ARN: selectors})

    (finding,) = scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT)

    assert finding.finding_id == _NO_MULTIREGION
    assert finding.severity == "critical"
    assert finding.title == "No multi-region CloudTrail trail is recording management events"
    assert finding.resource.ids == ["data-events"]
    assert finding.evidence.raw == {
        "trail_count": 1,
        "multi_region_count": 1,
        "without_management_events": ["data-events"],
    }
    assert finding.metadata == {"compliance_signal": True}


@pytest.mark.parametrize(
    "selectors",
    [
        pytest.param({"EventSelectors": [], "AdvancedEventSelectors": []}, id="no selectors"),
        pytest.param(_advanced({"resources.type": ["AWS::S3::Object"]}), id="no category"),
        pytest.param(
            {
                "AdvancedEventSelectors": [
                    {"FieldSelectors": [{"Field": "eventCategory", "StartsWith": ["D"]}]}
                ]
            },
            id="category without Equals",
        ),
        pytest.param(
            _advanced(_S3_DATA, {"resources.type": ["AWS::S3::Object"]}),
            id="one readable, one not",
        ),
    ],
)
def test_selectors_the_check_cannot_interpret_are_not_called_a_gap(selectors):
    """Not understanding a selector is not evidence that it leaves management events out."""
    ct = _FakeCT([_data_events_trail()], selectors={_DATA_ARN: selectors})
    assert scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT) == []


@pytest.mark.parametrize(
    "other",
    [
        pytest.param({"EventSelectors": [{"ReadWriteType": "All"}]}, id="records them"),
        pytest.param({}, id="selectors not understood"),
    ],
)
def test_a_data_events_trail_beside_another_logging_trail_is_no_gap(other):
    """A trail for data events beside one for management events is a sound split, and a trail whose
    selectors the check cannot interpret may be the one recording them."""
    ct = _FakeCT(
        [_data_events_trail(), _healthy_trail()],
        selectors={_DATA_ARN: _DATA_ONLY, _TRAIL_ARN: other},
    )
    assert scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT) == []


def test_a_data_events_trail_beside_a_write_only_one_leaves_the_gap_to_that_trail():
    ct = _FakeCT(
        [_data_events_trail(), _healthy_trail()],
        selectors={_DATA_ARN: _DATA_ONLY, _TRAIL_ARN: _records("WriteOnly")},
    )
    (finding,) = scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT)
    assert finding.evidence.raw == [
        {"name": "org-trail", "issues": ["management_events_WriteOnly_only"]}
    ]


def test_a_stopped_trail_does_not_stand_in_for_the_missing_record():
    ct = _FakeCT(
        [_data_events_trail(), _healthy_trail()],
        logging={_TRAIL_ARN: False},
        selectors={_DATA_ARN: _DATA_ONLY, _TRAIL_ARN: _records("All")},
    )
    by_id = _ids(scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT))
    assert set(by_id) == {_NO_MULTIREGION, "sec-cloudtrail-not-logging-us-east-1"}
    finding = by_id[_NO_MULTIREGION]
    assert finding.resource.ids == ["data-events"]
    assert finding.evidence.raw == {
        "trail_count": 2,
        "multi_region_count": 2,
        "without_management_events": ["data-events"],
    }


_NOT_LOGGING = "sec-cloudtrail-not-logging-us-east-1"


def _audit_trail(name="audit"):
    return {**_healthy_trail(name), "TrailARN": f"arn:aws:cloudtrail:us-east-1:111:trail/{name}"}


def _stopped_beside_data_events(*stopped, selector="All", others=()):
    """Findings for a logging data events trail beside these stopped trails."""
    arns = [t["TrailARN"] for t in stopped]
    ct = _FakeCT(
        [_data_events_trail(), *stopped, *others],
        logging=dict.fromkeys(arns, False),
        selectors={_DATA_ARN: _DATA_ONLY, **{arn: _records(selector) for arn in arns}},
    )
    return _ids(scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT))


def test_a_stopped_management_trail_is_restarted_not_doubled_by_the_data_events_one():
    """The two findings are read together. One said to restart the stopped trail and the other to
    turn on management events for the data events trail: doing both buys every event twice."""
    by_id = _stopped_beside_data_events(_audit_trail())

    record = by_id[_NO_MULTIREGION]
    assert record.severity == "critical"
    summary = record.recommendation.summary
    assert "start-logging --name audit" in summary and "charges" in summary
    assert "put-event-selectors" not in summary and "data-events" not in summary
    assert record.recommendation.warning is None  # no selector to set, so nothing to lose
    # The review rewrites the recommendation and never the description, so both carry it.
    assert "audit would record them but is stopped" in record.description
    assert _COPY_CHARGE in record.description
    assert "Restart logging" in by_id[_NOT_LOGGING].recommendation.summary


def test_a_stopped_management_trail_is_restarted_before_a_single_region_one_is_converted():
    by_id = _stopped_beside_data_events(_audit_trail(), others=[_single_region_trail("regional")])
    record = by_id[_NO_MULTIREGION]
    assert "start-logging --name audit" in record.recommendation.summary
    assert "is-multi-region-trail" not in record.recommendation.summary
    assert "Converting" not in record.description
    assert "1 single-region trail(s) in us-east-1: regional." in record.description


def test_only_one_of_several_stopped_management_trails_is_restarted():
    by_id = _stopped_beside_data_events(_audit_trail(), _audit_trail("audit-2"))

    assert "one trail only, audit or audit-2," in by_id[_NO_MULTIREGION].recommendation.summary
    stopped = by_id[_NOT_LOGGING]
    assert "each trail" not in stopped.recommendation.summary
    assert "one trail only, audit or audit-2," in stopped.recommendation.summary
    assert "charges" in stopped.recommendation.summary
    assert _COPY_CHARGE in stopped.description


def test_a_stopped_write_only_trail_is_restarted_and_widened():
    by_id = _stopped_beside_data_events(_audit_trail(), selector="WriteOnly")
    recommendation = by_id[_NO_MULTIREGION].recommendation
    description = by_id[_NO_MULTIREGION].description
    assert "audit would record only some of them and is stopped" in description
    assert "Restarting it and having it record both reads and writes is enough" in description
    assert "start-logging --name audit" in recommendation.summary
    assert "put-event-selectors" in recommendation.summary
    assert "data-events" not in recommendation.summary
    assert "replaces every selector" in recommendation.warning


def test_a_stopped_trail_that_records_everything_is_restarted_before_a_write_only_one():
    whole, partial = _audit_trail("whole"), _audit_trail("partial")
    ct = _FakeCT(
        [_data_events_trail(), partial, whole],
        logging={whole["TrailARN"]: False, partial["TrailARN"]: False},
        selectors={
            _DATA_ARN: _DATA_ONLY,
            whole["TrailARN"]: _records("All"),
            partial["TrailARN"]: _records("WriteOnly"),
        },
    )
    summary = _ids(scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT))[
        _NO_MULTIREGION
    ].recommendation.summary
    assert "start-logging --name whole" in summary and "partial" not in summary


def test_a_stopped_organization_trail_is_asked_for_before_the_data_events_one_is_changed():
    """This account cannot restart it, so it keeps its own way out, as the second choice."""
    record = _stopped_beside_data_events(_organization_trail())[_NO_MULTIREGION]

    summary = record.recommendation.summary
    assert summary.startswith("Ask account 222 to restart logging on organization trail")
    assert "Only if it stays stopped, turn on read and write management events" in summary
    assert "replaces every selector" in record.recommendation.warning
    assert "management-events would record them but is stopped" in record.description
    assert "owned by account 222" in record.description


def test_the_advice_for_a_data_events_trail_is_one_selector_not_another_trail():
    second = _data_events_trail(Name="more-data", TrailARN=f"{_DATA_ARN}-2")
    ct = _FakeCT(
        [_data_events_trail(), second],
        selectors={_DATA_ARN: _DATA_ONLY, f"{_DATA_ARN}-2": _DATA_ONLY},
    )
    (finding,) = scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT)

    summary = finding.recommendation.summary
    assert "put-event-selectors" in summary and "data-events or more-data" in summary
    assert "one trail" in summary and "Create" not in summary
    # The review rewrites the recommendation and never the description, so the charge is in both.
    assert "charges" in summary and _COPY_CHARGE in finding.description


def test_a_data_events_organization_trail_is_changed_by_the_account_that_owns_it():
    ct = _FakeCT([_organization_trail()], selectors={_ORG_TRAIL_ARN: _DATA_ONLY})

    by_id = _ids(scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT))

    finding = by_id[_NO_MULTIREGION]
    assert "owned by account 222" in finding.description
    assert "Ask account 222" in finding.recommendation.summary
    assert "put-event-selectors" not in finding.recommendation.summary
    # Nothing records management events, so a trail of the account's own is the free first copy.
    posture = by_id["sec-cloudtrail-posture-us-east-1"]
    assert "one more copy of the same events" not in posture.description


def test_a_single_region_trail_is_converted_rather_than_joined_by_a_second_one():
    trail = {
        **_healthy_trail("regional"),
        "TrailARN": "arn:aws:cloudtrail:us-east-1:111:trail/regional",
        "IsMultiRegionTrail": False,
        "KmsKeyId": None,
    }
    (finding,) = scan_cloudtrail_posture("us-east-1", _FakeCT([trail]), _ACCOUNT)

    # The review rewrites the recommendation and never the description, so both carry it.
    assert "1 single-region trail(s) in us-east-1: regional." in finding.description
    assert _COPY_CHARGE in finding.description
    assert "Converting" in finding.description
    summary = finding.recommendation.summary
    assert "Convert regional to a multi-region trail" in summary
    assert "update-trail" in summary and "--is-multi-region-trail" in summary
    assert "Create" not in summary
    # The review writes from the description: told nothing of the trail's controls, five real
    # reviews in six said to turn on log file validation, which it has.
    assert "regional lacks only encryption with a KMS key." in finding.description
    # Only the control the trail is missing, which the posture finding would open next.
    assert "KMS" in summary
    assert "validation" not in summary and "CloudWatch" not in summary


def test_only_one_of_several_single_region_trails_is_converted():
    """Converting each of them would put a copy per trail in every Region."""
    sound = {**_healthy_trail("t1"), "IsMultiRegionTrail": False}
    ct = _FakeCT([_single_region_trail("t0"), sound])
    (finding,) = scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT)
    summary = finding.recommendation.summary
    assert "Convert one trail only, t0 or t1," in summary
    assert "t0 lacks only" in finding.description and "t1 lacks" not in finding.description
    # t1 has every control, so nothing may be said to be missing from whichever is chosen.
    assert "CloudWatch Logs where that trail lacks them" in summary


def test_with_no_trail_in_sight_the_charge_covers_one_homed_in_another_region():
    """describe-trails lists the current Region's own trails and copies of multi-region ones, so a
    single-region trail in another Region is missing from the answer, not from the account."""
    (finding,) = scan_cloudtrail_posture("us-east-1", _FakeCT([]), _ACCOUNT)

    assert "another Region" in finding.description
    assert _COPY_CHARGE in finding.description
    assert "Create a multi-region trail" in finding.recommendation.summary


def test_a_single_region_organization_trail_is_converted_by_the_account_that_owns_it():
    ct = _FakeCT([_organization_trail(IsMultiRegionTrail=False)])
    (finding,) = scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT)

    assert "owned by account 222" in finding.description
    assert _COPY_CHARGE in finding.description
    assert "Ask account 222" in finding.recommendation.summary
    assert "update-trail" not in finding.recommendation.summary


def test_a_data_events_trail_beside_a_single_region_trail_converts_the_single_region_one():
    """A management selector on the data events trail would be the second copy in us-east-1."""
    ct = _FakeCT(
        [_data_events_trail(), _single_region_trail("regional")],
        selectors={_DATA_ARN: _DATA_ONLY},
    )
    (finding,) = scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT)

    assert finding.resource.ids == ["data-events"]
    assert "1 single-region trail(s) in us-east-1: regional." in finding.description
    assert "Convert regional to a multi-region trail" in finding.recommendation.summary
    assert "put-event-selectors" not in finding.recommendation.summary


class _CTDescribeFails:
    def __init__(self, error):
        self._error = error

    def describe_trails(self, **_):
        raise self._error


def _run_cloudtrail(ct):
    from opsybots_agents.scanning import PlannedScan, run_scan

    return run_scan(
        PlannedScan(
            "cloudtrail_posture",
            "detection",
            lambda: scan_cloudtrail_posture("us-east-1", ct, _ACCOUNT),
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
