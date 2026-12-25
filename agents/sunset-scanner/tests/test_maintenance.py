# SPDX-License-Identifier: Apache-2.0
from datetime import date, datetime, timezone

from botocore.exceptions import ClientError

from opsybots_agents.refusals import capture_refusals

from sunset_scanner.scanners.maintenance import scan_aws_health_deprecations
from sunset_scanner.scanners.maintenance import (
    scan_ec2_scheduled_events,
    scan_elasticache_required_updates,
    scan_rds_pending_maintenance,
)
from sunset_scanner.scanners.maintenance import (
    _cap_severity,
    _fetch_affected_entities,
    _fetch_event_details,
    _is_account_level_entity,
)


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


def _dt(y, m, d):
    return datetime(y, m, d, tzinfo=timezone.utc)


class _FakeRDS:
    def __init__(self, actions):
        self._a = actions

    def get_paginator(self, name):
        assert name == "describe_pending_maintenance_actions"
        return _FakePaginator([{"PendingMaintenanceActions": self._a}])


def test_rds_pending_maintenance_with_only_a_current_apply_date_is_not_forced():
    """REPREMISED for L3. This used to assert forced=True/critical from CurrentApplyDate alone.
    ForcedApplyDate is the field that actually distinguishes a required action from an
    available one, and this action carries none, so it is no longer forced."""
    rds = _FakeRDS(
        [
            {
                "ResourceIdentifier": "arn:aws:rds:us-east-1:1:db:prod-db",
                "PendingMaintenanceActionDetails": [
                    {
                        "Action": "system-update",
                        "CurrentApplyDate": _dt(2026, 1, 20),
                        "Description": "OS patch",
                    }
                ],
            }
        ]
    )
    findings = scan_rds_pending_maintenance("us-east-1", rds, now=date(2026, 1, 1))
    assert len(findings) == 1
    f = findings[0]
    assert f.metadata["forced"] is False and f.severity == "high"  # ~19 days out, unforced
    assert "prod-db" in f.resource.ids[0]


def test_rds_no_pending_actions_is_empty():
    assert scan_rds_pending_maintenance("us-east-1", _FakeRDS([]), now=date(2026, 1, 1)) == []


def test_rds_available_action_with_no_forced_date_is_not_forced():
    """AWS is on record that an `available` action "will not be applied to the resource
    automatically". ForcedApplyDate is the field that distinguishes it and was never read, so
    every pending action was marked forced and a near CurrentApplyDate read critical."""
    rds = _FakeRDS(
        [
            {
                "ResourceIdentifier": "arn:aws:rds:us-east-1:1:db:prod-db",
                "PendingMaintenanceActionDetails": [
                    {"Action": "system-update", "AutoAppliedAfterDate": _dt(2026, 1, 20)}
                ],
            }
        ]
    )
    findings = scan_rds_pending_maintenance("us-east-1", rds, now=date(2026, 1, 1))
    assert len(findings) == 1
    assert findings[0].metadata["forced"] is False
    assert findings[0].severity != "critical"


def test_rds_action_with_a_forced_apply_date_is_forced_and_grades_on_it():
    """The negative control, and it must grade on ForcedApplyDate rather than on whichever
    other date happens to be nearer."""
    rds = _FakeRDS(
        [
            {
                "ResourceIdentifier": "arn:aws:rds:us-east-1:1:db:prod-db",
                "PendingMaintenanceActionDetails": [
                    {
                        "Action": "system-update",
                        "AutoAppliedAfterDate": _dt(2026, 6, 1),
                        "ForcedApplyDate": _dt(2026, 1, 20),
                    }
                ],
            }
        ]
    )
    findings = scan_rds_pending_maintenance("us-east-1", rds, now=date(2026, 1, 1))
    f = findings[0]
    assert f.metadata["forced"] is True
    assert f.metadata["days_until"] == 19
    assert f.severity == "critical"


class _FakeEC2:
    def __init__(self, statuses):
        self._s = statuses

    def get_paginator(self, name):
        assert name == "describe_instance_status"
        return _FakePaginator([{"InstanceStatuses": self._s}])


def test_ec2_scheduled_retirement_is_forced():
    ec2 = _FakeEC2(
        [
            {
                "InstanceId": "i-1",
                "Events": [
                    {
                        "Code": "instance-retirement",
                        "NotBefore": _dt(2026, 1, 15),
                        "Description": "retire",
                    }
                ],
            }
        ]
    )
    findings = scan_ec2_scheduled_events("us-east-1", ec2, now=date(2026, 1, 1))
    assert len(findings) == 1 and findings[0].metadata["forced"] is True
    assert findings[0].resource.ids == ["i-1"]


def test_ec2_no_events_is_empty():
    ec2 = _FakeEC2([{"InstanceId": "i-1", "Events": []}])
    assert scan_ec2_scheduled_events("us-east-1", ec2, now=date(2026, 1, 1)) == []


def test_ec2_completed_events_are_skipped():
    """A completed event keeps being described for up to a week, its NotBefore is in the past,
    and base_severity(negative, forced) returns critical, so a finished reboot resurfaced as a
    brand-new critical every run for a week."""
    ec2 = _FakeEC2(
        [
            {
                "InstanceId": "i-1",
                "Events": [
                    {
                        "Code": "instance-reboot",
                        "NotBefore": _dt(2025, 12, 20),
                        "Description": "[Completed] Scheduled reboot",
                    }
                ],
            }
        ]
    )
    assert scan_ec2_scheduled_events("us-east-1", ec2, now=date(2026, 1, 1)) == []


def test_ec2_a_pending_event_is_still_reported():
    ec2 = _FakeEC2(
        [
            {
                "InstanceId": "i-1",
                "Events": [
                    {
                        "Code": "instance-retirement",
                        "NotBefore": _dt(2026, 1, 15),
                        "Description": "Scheduled retirement",
                    }
                ],
            }
        ]
    )
    findings = scan_ec2_scheduled_events("us-east-1", ec2, now=date(2026, 1, 1))
    assert len(findings) == 1 and findings[0].metadata["forced"] is True


def test_ec2_a_mixed_instance_reports_only_the_pending_event():
    ec2 = _FakeEC2(
        [
            {
                "InstanceId": "i-1",
                "Events": [
                    {
                        "Code": "instance-reboot",
                        "NotBefore": _dt(2025, 12, 1),
                        "Description": "[Completed] done",
                    },
                    {
                        "Code": "instance-retirement",
                        "NotBefore": _dt(2026, 1, 15),
                        "Description": "pending",
                    },
                ],
            }
        ]
    )
    findings = scan_ec2_scheduled_events("us-east-1", ec2, now=date(2026, 1, 1))
    assert [f.finding_id for f in findings] == ["sun-ec2-event-instance-retirement-us-east-1"]


class _FakeElastiCache:
    def __init__(self, updates):
        self._u = updates

    def get_paginator(self, name):
        if name == "describe_service_updates":
            # No service-update data by default: the helper must not be handed an exception
            # type it does not catch, so this returns an empty page rather than raising
            # AssertionError from a strict name guard.
            return _FakePaginator([{"ServiceUpdates": []}])
        assert name == "describe_update_actions"
        return _FakePaginator([{"UpdateActions": self._u}])


def test_elasticache_required_update_is_forced():
    ec = _FakeElastiCache(
        [
            {
                "CacheClusterId": "redis-1",
                "ServiceUpdateName": "elasticache-2026-security",
                "UpdateActionStatus": "not-applied",
                "ServiceUpdateRecommendedApplyByDate": _dt(2026, 2, 1),
            }
        ]
    )
    findings = scan_elasticache_required_updates("us-east-1", ec, now=date(2026, 1, 1))
    assert len(findings) == 1 and findings[0].metadata["forced"] is True


def test_elasticache_applied_update_is_empty():
    ec = _FakeElastiCache(
        [{"CacheClusterId": "r", "ServiceUpdateName": "x", "UpdateActionStatus": "complete"}]
    )
    assert scan_elasticache_required_updates("us-east-1", ec, now=date(2026, 1, 1)) == []


class _FakeElastiCacheWithServiceUpdates(_FakeElastiCache):
    def __init__(self, updates, service_updates=None, service_updates_error=None):
        super().__init__(updates)
        self._service_updates = service_updates or []
        self._service_updates_error = service_updates_error

    def get_paginator(self, name):
        if name == "describe_service_updates":
            if self._service_updates_error is not None:
                raise self._service_updates_error
            return _FakePaginator([{"ServiceUpdates": self._service_updates}])
        return super().get_paginator(name)


def _update_action(name="elasticache-2026-security", apply_by=None):
    return {
        "CacheClusterId": "redis-1",
        "ServiceUpdateName": name,
        "UpdateActionStatus": "not-applied",
        "ServiceUpdateRecommendedApplyByDate": apply_by or _dt(2026, 2, 1),
    }


def _service_update(name="elasticache-2026-security", auto_update=True):
    return {
        "ServiceUpdateName": name,
        "AutoUpdateAfterRecommendedApplyByDate": auto_update,
    }


def test_an_optional_elasticache_update_is_not_forced():
    """AWS: an update without auto-update "is not applied automatically" and is marked Complete
    once it expires. Marking it forced made it critical-eligible for something AWS has said it
    will not do, and the flag lives only on DescribeServiceUpdates, which this scanner never
    called."""
    ec = _FakeElastiCacheWithServiceUpdates(
        [_update_action()], service_updates=[_service_update(auto_update=False)]
    )
    findings = scan_elasticache_required_updates("us-east-1", ec, now=date(2026, 1, 1))
    assert len(findings) == 1
    f = findings[0]
    assert f.metadata["forced"] is False
    assert f.severity != "critical"


def test_a_required_elasticache_update_is_still_forced():
    """The negative control: an auto-update update really is applied for you."""
    ec = _FakeElastiCacheWithServiceUpdates(
        [_update_action()], service_updates=[_service_update(auto_update=True)]
    )
    findings = scan_elasticache_required_updates("us-east-1", ec, now=date(2026, 1, 1))
    assert findings[0].metadata["forced"] is True


def test_an_unreadable_service_update_list_keeps_the_cautious_answer():
    """FAIL SOFT toward the PRE-FIX behaviour: elasticache:DescribeServiceUpdates is new in
    this release, so a not-yet-upgraded account cannot read it, and with no data the check
    cannot tell an optional update from a required one. The cautious answer is forced."""
    from botocore.exceptions import ClientError

    ec = _FakeElastiCacheWithServiceUpdates(
        [_update_action()],
        service_updates_error=ClientError(
            {"Error": {"Code": "AccessDeniedException"}}, "DescribeServiceUpdates"
        ),
    )
    with capture_refusals() as rec:
        findings = scan_elasticache_required_updates("us-east-1", ec, now=date(2026, 1, 1))
    assert findings[0].metadata["forced"] is True
    assert rec == {"elasticache:DescribeServiceUpdates": 1}


def test_a_throttled_service_update_list_raises():
    import pytest

    ec = _FakeElastiCacheWithServiceUpdates(
        [_update_action()],
        service_updates_error=ClientError(
            {"Error": {"Code": "ThrottlingException"}}, "DescribeServiceUpdates"
        ),
    )
    with capture_refusals(), pytest.raises(ClientError):
        scan_elasticache_required_updates("us-east-1", ec, now=date(2026, 1, 1))


def test_an_update_absent_from_the_service_update_list_keeps_the_cautious_answer():
    ec = _FakeElastiCacheWithServiceUpdates([_update_action()], service_updates=[])
    findings = scan_elasticache_required_updates("us-east-1", ec, now=date(2026, 1, 1))
    assert findings[0].metadata["forced"] is True


class _FakeHealthOK:
    def __init__(self, events, details=None, entities=None):
        self._events = events
        self._details = details or {}
        self._entities = entities or {}

    def get_paginator(self, name):
        if name == "describe_events":
            return _FakePaginator([{"events": self._events}])
        assert name == "describe_affected_entities"
        return _EntityPaginator(self._entities, [])

    def describe_event_details(self, eventArns):
        return {
            "successfulSet": [
                {
                    "event": {"arn": a},
                    "eventDescription": {"latestDescription": self._details.get(a, "")},
                }
                for a in eventArns
            ]
        }


def test_health_deprecation_event_becomes_finding():
    health = _FakeHealthOK(
        events=[
            {
                "arn": "arn:aws:health:::event/EC2/x",
                "eventTypeCode": "AWS_EC2_INSTANCE_DEPRECATION",
                "eventTypeCategory": "scheduledChange",
                "startTime": _dt(2026, 2, 1),
                "service": "EC2",
            }
        ],
        entities={"arn:aws:health:::event/EC2/x": ["i-0abc123def4567890"]},
    )
    findings = scan_aws_health_deprecations(health, now=date(2026, 1, 1))
    assert len(findings) == 1 and findings[0].metadata["forced"] is True
    assert "health" in findings[0].tags
    assert findings[0].resource.ids == ["i-0abc123def4567890"]


class _FakeHealthNoSub:
    def get_paginator(self, name):
        raise ClientError(
            {
                "Error": {
                    "Code": "SubscriptionRequiredException",
                    "Message": "needs Business support",
                }
            },
            "DescribeEvents",
        )


def test_health_subscription_required_returns_empty():
    # No Business/Enterprise support: must skip cleanly, not raise.
    # It is an ANSWER (no permission fixes it), so nothing is recorded as refused.
    with capture_refusals() as rec:
        assert scan_aws_health_deprecations(_FakeHealthNoSub(), now=date(2026, 1, 1)) == []
    assert rec == {}


def test_health_describe_events_refusal_is_recorded_by_run_scan_not_swallowed():
    class _Denied:
        def get_paginator(self, name):
            raise ClientError({"Error": {"Code": "AccessDeniedException"}}, "DescribeEvents")

    import pytest

    with pytest.raises(ClientError):
        scan_aws_health_deprecations(_Denied(), now=date(2026, 1, 1))


class _FakeHealthOtherError:
    def get_paginator(self, name):
        raise ClientError(
            {"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "DescribeEvents"
        )


def test_health_other_error_propagates():
    import pytest

    with pytest.raises(ClientError):
        scan_aws_health_deprecations(_FakeHealthOtherError(), now=date(2026, 1, 1))


class _EntityPaginator:
    """Honours the eventArns filter and splits each event's entities across two pages,
    so a caller that reads only the first page loses data."""

    def __init__(self, by_arn, seen_chunk_sizes):
        self._by_arn = by_arn
        self._seen = seen_chunk_sizes

    def paginate(self, **kwargs):
        chunk = kwargs["filter"]["eventArns"]
        self._seen.append(len(chunk))
        first, second = [], []
        for arn in chunk:
            vals = self._by_arn.get(arn, [])
            for i, v in enumerate(vals):
                (first if i == 0 else second).append({"eventArn": arn, "entityValue": v})
        return iter([{"entities": first}, {"entities": second}])


class _FakeHealthEntities:
    def __init__(self, by_arn, details=None, fail_entities=False):
        self._by_arn = by_arn
        self._details = details or {}
        self._fail = fail_entities
        self.entity_chunk_sizes = []
        self.detail_chunk_sizes = []

    def get_paginator(self, name):
        assert name == "describe_affected_entities"
        if self._fail:
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException"}}, "DescribeAffectedEntities"
            )
        return _EntityPaginator(self._by_arn, self.entity_chunk_sizes)

    def describe_event_details(self, eventArns):
        self.detail_chunk_sizes.append(len(eventArns))
        if len(eventArns) > 10:
            raise ClientError({"Error": {"Code": "ValidationException"}}, "DescribeEventDetails")
        return {
            "successfulSet": [
                {
                    "event": {"arn": a},
                    "eventDescription": {"latestDescription": self._details.get(a, "")},
                }
                for a in eventArns
                if a in self._details
            ]
        }


def test_is_account_level_entity_accepts_both_live_sentinels():
    assert _is_account_level_entity("123456789012") is True
    assert _is_account_level_entity("AWS_ACCOUNT") is True
    assert _is_account_level_entity("arn:aws:lambda:us-east-1:123456789012:function:f") is False
    assert _is_account_level_entity("integrations|prd") is False
    assert _is_account_level_entity("sa-east-1") is False


def test_cap_severity_lowers_only_when_above_the_ceiling():
    assert _cap_severity("critical", "medium") == "medium"
    assert _cap_severity("high", "medium") == "medium"
    assert _cap_severity("low", "medium") == "low"
    assert _cap_severity("info", "medium") == "info"


def test_fetch_affected_entities_reads_every_page():
    by_arn = {"a1": ["e1", "e2", "e3"], "a2": ["e4"]}
    health = _FakeHealthEntities(by_arn)
    resolved, unresolved = _fetch_affected_entities(health, ["a1", "a2"])
    assert resolved["a1"] == ["e1", "e2", "e3"]
    assert resolved["a2"] == ["e4"]
    assert unresolved == set()


def test_fetch_affected_entities_chunks_at_ten_arns():
    arns = [f"a{i}" for i in range(25)]
    health = _FakeHealthEntities({a: [f"v{a}"] for a in arns})
    resolved, unresolved = _fetch_affected_entities(health, arns)
    assert health.entity_chunk_sizes == [10, 10, 5]
    assert len(resolved) == 25 and unresolved == set()


def test_fetch_affected_entities_records_a_refusal_and_reports_it_unresolved():
    health = _FakeHealthEntities({"a1": ["e1"], "a2": ["e2"]}, fail_entities=True)
    with capture_refusals() as rec:
        resolved, unresolved = _fetch_affected_entities(health, ["a1", "a2"])
    assert unresolved == {"a1", "a2"}
    assert resolved["a1"] == []
    assert rec == {"health:DescribeAffectedEntities": 2}


def test_fetch_affected_entities_throttling_raises():
    import pytest

    class _Throttled:
        def get_paginator(self, name):
            raise ClientError(
                {"Error": {"Code": "ThrottlingException"}}, "DescribeAffectedEntities"
            )

    with capture_refusals(), pytest.raises(ClientError):
        _fetch_affected_entities(_Throttled(), ["a1"])


class _RefusingDetails:
    def __init__(self, code):
        self._code = code

    def describe_event_details(self, eventArns):
        raise ClientError({"Error": {"Code": self._code, "Message": "x"}}, "DescribeEventDetails")


def test_fetch_event_details_whole_refusal_records_the_action():
    with capture_refusals() as rec:
        assert _fetch_event_details(_RefusingDetails("AccessDeniedException"), ["a", "b"]) == {}
    assert rec == {"health:DescribeEventDetails": 2}


def test_fetch_event_details_one_chunk_refused_among_readable():
    class _Mixed(_FakeHealthEntities):
        def describe_event_details(self, eventArns):
            if "a0" in eventArns:
                raise ClientError(
                    {"Error": {"Code": "AccessDeniedException"}}, "DescribeEventDetails"
                )
            return super().describe_event_details(eventArns)

    arns = [f"a{i}" for i in range(12)]
    health = _Mixed({}, details={a: f"d {a}" for a in arns})
    with capture_refusals() as rec:
        got = _fetch_event_details(health, arns)
    assert set(got) == {"a10", "a11"}
    assert rec == {"health:DescribeEventDetails": 10}


def test_fetch_event_details_throttling_raises():
    import pytest

    with capture_refusals(), pytest.raises(ClientError):
        _fetch_event_details(_RefusingDetails("ThrottlingException"), ["a"])


def test_a_refused_health_event_details_read_is_recorded_by_the_full_scan():
    class _H(_FakeHealthFull):
        def describe_event_details(self, eventArns):
            raise ClientError({"Error": {"Code": "AccessDeniedException"}}, "DescribeEventDetails")

    health = _H(
        events=[_event("arn:x", "AWS_LAMBDA_PLANNED_LIFECYCLE_EVENT", _dt(2026, 8, 5))],
        entities={"arn:x": ["arn:aws:lambda:x"]},
    )
    with capture_refusals() as rec:
        scan_aws_health_deprecations(health, now=date(2026, 8, 3))
    assert rec == {"health:DescribeEventDetails": 1}


def test_fetch_event_details_chunks_at_ten_arns():
    arns = [f"a{i}" for i in range(25)]
    health = _FakeHealthEntities({}, details={a: f"desc {a}" for a in arns})
    got = _fetch_event_details(health, arns)
    assert health.detail_chunk_sizes == [10, 10, 5]
    assert got["a0"] == "desc a0"
    assert got["a24"] == "desc a24"
    assert len(got) == 25


class _FakeHealthFull:
    def __init__(self, events, entities=None, details=None, fail_entities=False):
        self._events = events
        self._entities = entities or {}
        self._details = details or {}
        self._fail = fail_entities

    def get_paginator(self, name):
        if name == "describe_events":
            return _FakePaginator([{"events": self._events}])
        assert name == "describe_affected_entities"
        if self._fail:
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException"}}, "DescribeAffectedEntities"
            )
        return _EntityPaginator(self._entities, [])

    def describe_event_details(self, eventArns):
        return {
            "successfulSet": [
                {
                    "event": {"arn": a},
                    "eventDescription": {"latestDescription": self._details.get(a, "")},
                }
                for a in eventArns
                if a in self._details
            ]
        }


def _event(arn, code, start, service="LAMBDA"):
    return {
        "arn": arn,
        "eventTypeCode": code,
        "eventTypeCategory": "scheduledChange",
        "startTime": start,
        "service": service,
    }


def test_same_event_type_code_yields_one_finding_per_event():
    health = _FakeHealthFull(
        events=[
            _event("arn:a1", "AWS_LAMBDA_PLANNED_LIFECYCLE_EVENT", _dt(2025, 9, 1)),
            _event("arn:a2", "AWS_LAMBDA_PLANNED_LIFECYCLE_EVENT", _dt(2027, 2, 1)),
        ],
        entities={
            "arn:a1": ["arn:aws:lambda:us-east-1:123456789012:function:one"],
            "arn:a2": ["arn:aws:lambda:us-east-1:123456789012:function:two"],
        },
    )
    findings = scan_aws_health_deprecations(health, now=date(2026, 8, 3))
    assert len(findings) == 2
    assert len({f.finding_id for f in findings}) == 2
    by_sev = sorted(f.severity for f in findings)
    assert by_sev == ["critical", "low"]


def test_account_level_notice_with_a_past_date_is_info():
    health = _FakeHealthFull(
        events=[_event("arn:d", "AWS_DEEPRACER_PLANNED_LIFECYCLE_EVENT", _dt(2024, 10, 31))],
        entities={"arn:d": ["123456789012"]},
    )
    findings = scan_aws_health_deprecations(health, now=date(2026, 8, 3))
    assert len(findings) == 1
    assert findings[0].severity == "info"
    assert findings[0].metadata["forced"] is False
    assert "account-notice" in findings[0].tags


def test_zero_entities_resolved_successfully_is_account_level():
    # The lookup succeeds (no ClientError) but returns nothing for this arn: it is absent
    # from the entities map entirely, distinct from fail_entities (a failed lookup). AWS
    # Health commonly returns no entities at all for an account-level notice, so this is the
    # common production shape, not an edge case.
    health = _FakeHealthFull(
        events=[_event("arn:z", "AWS_SOME_ACCOUNT_LEVEL_NOTICE", _dt(2024, 10, 31))],
    )
    findings = scan_aws_health_deprecations(health, now=date(2026, 8, 3))
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == "info"
    assert f.metadata["forced"] is False
    assert "account-notice" in f.tags


def test_account_level_notice_with_a_near_date_is_capped_at_medium():
    health = _FakeHealthFull(
        events=[_event("arn:o", "AWS_ORGANIZATIONS_PLANNED_LIFECYCLE_EVENT", _dt(2026, 8, 23))],
        entities={"arn:o": ["AWS_ACCOUNT"]},
    )
    findings = scan_aws_health_deprecations(health, now=date(2026, 8, 3))
    assert findings[0].severity == "medium"


def test_real_resources_become_the_resource_ids_and_set_the_prod_signal():
    health = _FakeHealthFull(
        events=[_event("arn:e", "AWS_ECS_TASK_PATCHING_RETIREMENT", _dt(2026, 8, 5), "ECS")],
        entities={"arn:e": ["integrations|prd", "integrations|premirth"]},
    )
    findings = scan_aws_health_deprecations(health, now=date(2026, 8, 3))
    f = findings[0]
    assert f.resource.ids == ["integrations|prd", "integrations|premirth"]
    assert f.resource.type == "aws:ecs:task"
    assert f.metadata["prod_signal"] is True
    assert f.severity == "critical"


def test_real_resources_use_a_mapped_service_kind_in_the_resource_type():
    health = _FakeHealthFull(
        events=[_event("arn:l", "AWS_LAMBDA_PLANNED_LIFECYCLE_EVENT", _dt(2026, 8, 5), "LAMBDA")],
        entities={"arn:l": ["arn:aws:lambda:us-east-1:123456789012:function:one"]},
    )
    findings = scan_aws_health_deprecations(health, now=date(2026, 8, 3))
    assert findings[0].resource.type == "aws:lambda:function"


def test_real_resources_fall_back_to_a_generic_kind_for_an_unmapped_service():
    health = _FakeHealthFull(
        events=[_event("arn:s", "AWS_SDK_UPDATE_REQUIRED", _dt(2026, 8, 5), "SDK")],
        entities={"arn:s": ["us-east-1"]},
    )
    findings = scan_aws_health_deprecations(health, now=date(2026, 8, 3))
    assert findings[0].resource.type == "aws:sdk:resource"


def test_unresolved_entities_keep_the_finding_and_disclose_the_gap():
    health = _FakeHealthFull(
        events=[_event("arn:x", "AWS_LAMBDA_PLANNED_LIFECYCLE_EVENT", _dt(2026, 8, 5))],
        fail_entities=True,
    )
    with capture_refusals() as rec:
        findings = scan_aws_health_deprecations(health, now=date(2026, 8, 3))
    assert rec == {"health:DescribeAffectedEntities": 1}
    f = findings[0]
    assert "entities-unresolved" in f.tags
    assert f.resource.ids == ["arn:x"]
    assert f.metadata["forced"] is True


def test_aws_description_reaches_the_finding():
    health = _FakeHealthFull(
        events=[_event("arn:i", "AWS_IOT1CLICK_PLANNED_LIFECYCLE_EVENT", _dt(2024, 12, 16))],
        entities={"arn:i": ["123456789012"]},
        details={"arn:i": "AWS will discontinue AWS IoT 1-Click."},
    )
    findings = scan_aws_health_deprecations(health, now=date(2026, 8, 3))
    assert "AWS will discontinue AWS IoT 1-Click." in findings[0].description
    assert "See the AWS Health Dashboard" not in findings[0].description


def test_finding_ids_are_stable_across_runs():
    ev = _event("arn:stable", "AWS_LAMBDA_PLANNED_LIFECYCLE_EVENT", _dt(2026, 9, 1))
    first = scan_aws_health_deprecations(
        _FakeHealthFull(events=[ev], entities={"arn:stable": ["arn:aws:lambda:x"]}),
        now=date(2026, 8, 3),
    )
    second = scan_aws_health_deprecations(
        _FakeHealthFull(events=[ev], entities={"arn:stable": ["arn:aws:lambda:x"]}),
        now=date(2026, 8, 10),
    )
    assert first[0].finding_id == second[0].finding_id
