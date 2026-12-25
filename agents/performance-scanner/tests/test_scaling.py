# SPDX-License-Identifier: Apache-2.0
import pytest
from botocore.exceptions import ClientError


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _PoliciesPaginator:
    """describe_policies paginator, keyed by the AutoScalingGroupName kwarg it was called with.

    pages_by_group: dict group name -> list of pages, each page a list of policy dicts.
    """

    def __init__(self, pages_by_group):
        self._pages_by_group = pages_by_group

    def paginate(self, AutoScalingGroupName):
        pages = self._pages_by_group.get(AutoScalingGroupName, [[]])
        return iter([{"ScalingPolicies": p} for p in pages])


class _FakeASG:
    def __init__(self, groups, policies_by_group):
        self._g = groups
        # policies_by_group: dict group name -> list of pages, each page a list of policy dicts
        self._p = policies_by_group

    def get_paginator(self, name):
        if name == "describe_auto_scaling_groups":
            return _FakePaginator([{"AutoScalingGroups": self._g}])
        if name == "describe_policies":
            return _PoliciesPaginator(self._p)
        if name == "describe_scheduled_actions":
            # No fixture below sets up scheduled actions unless it subclasses this to add them
            # (_FakeASGWithSchedules); every other caller, including the pre-existing
            # _FakeASGWithErrors fixtures from #298, gets an empty page rather than an
            # AssertionError.
            return _FakePaginator([{"ScheduledUpdateGroupActions": []}])
        raise AssertionError(name)


def test_asg_fixed_size_flagged():
    from performance_scanner.scanners import scan_asg_no_headroom

    asg = _FakeASG(
        [{"AutoScalingGroupName": "web", "MinSize": 2, "MaxSize": 2}],
        {"web": [[{"PolicyName": "p"}]]},
    )
    findings = scan_asg_no_headroom("us-east-1", asg)
    # MinSize==MaxSize cannot grow whatever policies exist, which is the acute half of this
    # check, so it escalates off the `low` base.
    assert len(findings) == 1 and findings[0].severity == "medium"
    assert findings[0].resource.ids == ["web"]


def test_asg_no_policy_flagged():
    from performance_scanner.scanners import scan_asg_no_headroom

    asg = _FakeASG([{"AutoScalingGroupName": "web", "MinSize": 1, "MaxSize": 5}], {"web": [[]]})
    findings = scan_asg_no_headroom("us-east-1", asg)
    # Room to grow but nothing to trigger it: still a gap, and the milder of the two.
    assert len(findings) == 1 and findings[0].severity == "low"


def test_asg_with_headroom_and_policy_is_empty():
    from performance_scanner.scanners import scan_asg_no_headroom

    asg = _FakeASG(
        [{"AutoScalingGroupName": "web", "MinSize": 1, "MaxSize": 5}],
        {"web": [[{"PolicyName": "p"}]]},
    )
    assert scan_asg_no_headroom("us-east-1", asg) == []


def test_asg_policy_on_second_page_is_not_flagged():
    # The ASG's only scaling policy sits on page two of describe_policies. If the scanner only
    # read page one it would see zero policies and wrongly report the ASG as unscaled.
    from performance_scanner.scanners import scan_asg_no_headroom

    asg = _FakeASG(
        [{"AutoScalingGroupName": "web", "MinSize": 1, "MaxSize": 5}],
        {"web": [[], [{"PolicyName": "p"}]]},
    )
    assert scan_asg_no_headroom("us-east-1", asg) == []


class _FakeAppScaling:
    def __init__(self, targets):
        self._t = targets

    def get_paginator(self, name):
        assert name == "describe_scalable_targets"
        return _FakePaginator([{"ScalableTargets": self._t}])


class _FakeECS:
    def __init__(self, clusters, services_by_cluster):
        self._c = clusters
        self._s = services_by_cluster

    def get_paginator(self, name):
        if name == "list_clusters":
            return _FakePaginator([{"clusterArns": self._c}])
        if name == "list_services":
            arns = next(iter(self._s.values()))
            return _FakePaginator([{"serviceArns": arns}])
        raise AssertionError(name)

    def describe_services(self, cluster, services):
        # Real ECS always answers this call and always returns a schedulingStrategy; the base
        # fixture defaults every service to REPLICA, so every pre-existing test (none of which
        # cares about DAEMON exclusion) keeps flagging exactly the services it flagged before L2.
        return {
            "services": [
                {"serviceName": s.rsplit("/", 1)[-1], "schedulingStrategy": "REPLICA"}
                for s in services
            ]
        }


def test_ecs_service_without_target_flagged():
    from performance_scanner.scanners import scan_ecs_no_autoscaling

    ecs = _FakeECS(
        ["arn:aws:ecs:us-east-1:1:cluster/prod"],
        {"prod": ["arn:aws:ecs:us-east-1:1:service/prod/api"]},
    )
    appscaling = _FakeAppScaling([])  # no targets registered
    findings = scan_ecs_no_autoscaling("us-east-1", ecs, appscaling)
    assert len(findings) == 1 and findings[0].severity == "low"
    assert findings[0].resource.ids == ["service/prod/api"]


def test_ecs_service_with_target_is_empty():
    from performance_scanner.scanners import scan_ecs_no_autoscaling

    ecs = _FakeECS(
        ["arn:aws:ecs:us-east-1:1:cluster/prod"],
        {"prod": ["arn:aws:ecs:us-east-1:1:service/prod/api"]},
    )
    appscaling = _FakeAppScaling([{"ResourceId": "service/prod/api"}])
    assert scan_ecs_no_autoscaling("us-east-1", ecs, appscaling) == []


class _FakeDDB:
    def __init__(self, tables, descs):
        self._t = tables
        self._d = descs

    def get_paginator(self, name):
        assert name == "list_tables"
        return _FakePaginator([{"TableNames": self._t}])

    def describe_table(self, TableName):
        return {"Table": self._d[TableName]}


def test_ddb_provisioned_without_autoscaling_flagged():
    from performance_scanner.scanners import scan_dynamodb_provisioned_no_autoscaling

    ddb = _FakeDDB(["orders"], {"orders": {"BillingModeSummary": {"BillingMode": "PROVISIONED"}}})
    appscaling = _FakeAppScaling([])
    findings = scan_dynamodb_provisioned_no_autoscaling("us-east-1", ddb, appscaling)
    # The id now carries the "table/" prefix so it shares a namespace with the GSI ids this
    # scanner also emits ("table/<name>/index/<index>"); the bare table name is no longer used.
    assert len(findings) == 1 and findings[0].resource.ids == ["table/orders"]


def test_ddb_on_demand_is_empty():
    from performance_scanner.scanners import scan_dynamodb_provisioned_no_autoscaling

    ddb = _FakeDDB(
        ["orders"], {"orders": {"BillingModeSummary": {"BillingMode": "PAY_PER_REQUEST"}}}
    )
    assert scan_dynamodb_provisioned_no_autoscaling("us-east-1", ddb, _FakeAppScaling([])) == []


class _PartiallyDeniedDDB:
    """One table the caller may not describe, one healthy provisioned table."""

    def __init__(self, denied_code):
        self._denied_code = denied_code

    def get_paginator(self, name):
        assert name == "list_tables"
        return _FakePaginator([{"TableNames": ["denied", "orders"]}])

    def describe_table(self, TableName):
        if TableName == "denied":
            raise ClientError({"Error": {"Code": self._denied_code}}, "DescribeTable")
        return {"Table": {"BillingModeSummary": {"BillingMode": "PROVISIONED"}}}


def test_ddb_access_denied_on_one_table_still_reports_the_rest():
    # A permissions boundary can deny DescribeTable on ONE table (the Terraform lock table is
    # denied outright). That must not cost the whole scanner: failing here reports zero
    # findings every run, which is the false all-clear shape.
    from performance_scanner.scanners import scan_dynamodb_provisioned_no_autoscaling

    from opsybots_agents.refusals import capture_refusals

    with capture_refusals() as rec:
        findings = scan_dynamodb_provisioned_no_autoscaling(
            "us-east-1", _PartiallyDeniedDDB("AccessDeniedException"), _FakeAppScaling([])
        )
    assert len(findings) == 1 and findings[0].resource.ids == ["table/orders"]
    assert rec == {"dynamodb:DescribeTable": 1}


def test_ddb_every_table_refused_is_recorded_not_a_pass():
    from opsybots_agents.refusals import capture_refusals
    from performance_scanner.scanners import scan_dynamodb_provisioned_no_autoscaling

    class _AllDenied(_PartiallyDeniedDDB):
        def describe_table(self, TableName):
            raise ClientError({"Error": {"Code": "AccessDeniedException"}}, "DescribeTable")

    with capture_refusals() as rec:
        findings = scan_dynamodb_provisioned_no_autoscaling(
            "us-east-1", _AllDenied("AccessDeniedException"), _FakeAppScaling([])
        )
    assert findings == []
    assert rec == {"dynamodb:DescribeTable": 2}


def test_ddb_non_access_errors_still_propagate():
    # Throttling is not a permissions answer: swallowing it would silently undercount.
    from performance_scanner.scanners import scan_dynamodb_provisioned_no_autoscaling

    with pytest.raises(ClientError):
        scan_dynamodb_provisioned_no_autoscaling(
            "us-east-1", _PartiallyDeniedDDB("ThrottlingException"), _FakeAppScaling([])
        )


# --- per-ASG describe_policies failures (#298) ------------------------------------------------
#
# The `except ClientError` inside the loop over ASGs was exercised only by happy-path fakes.
# Writing these showed the issue's premise was wrong twice over: the failing group was NOT
# skipped (an empty policy list reads as "no scaling policy", so it was FLAGGED), and every
# ClientError was swallowed, including throttling, which the rest of this agent re-raises.


class _DeniedPoliciesPaginator(_PoliciesPaginator):
    """describe_policies that raises for named groups once iteration starts.

    Matching real botocore, get_paginator() and paginate() are fine; the error surfaces on the
    first page, which is where the scanner's try/except actually has to catch it.
    """

    def __init__(self, pages_by_group, errors_by_group):
        super().__init__(pages_by_group)
        self._errors = errors_by_group

    def paginate(self, AutoScalingGroupName):
        err = self._errors.get(AutoScalingGroupName)
        if err is None:
            return super().paginate(AutoScalingGroupName=AutoScalingGroupName)

        def _pages():
            raise err
            yield  # pragma: no cover - unreachable, keeps this a generator function

        return _pages()


class _FakeASGWithErrors(_FakeASG):
    def __init__(self, groups, policies_by_group, errors_by_group):
        super().__init__(groups, policies_by_group)
        self._errors = errors_by_group

    def get_paginator(self, name):
        if name == "describe_policies":
            return _DeniedPoliciesPaginator(self._p, self._errors)
        return super().get_paginator(name)


def _client_error(code):
    return ClientError({"Error": {"Code": code, "Message": "x"}}, "DescribePolicies")


def test_asg_denied_policy_read_does_not_become_a_no_policy_finding():
    """An unreadable policy list is unknown, not absent.

    Flagging here tells a customer their ASG has no scaling policy when the truth is that our
    role could not look. The group has real headroom (Min 1, Max 5), so the only reason to
    report it would be the denial itself.
    """
    from performance_scanner.scanners import scan_asg_no_headroom

    asg = _FakeASGWithErrors(
        [{"AutoScalingGroupName": "web", "MinSize": 1, "MaxSize": 5}],
        {},
        {"web": _client_error("AccessDenied")},
    )

    from opsybots_agents.refusals import capture_refusals

    with capture_refusals() as rec:
        assert scan_asg_no_headroom("us-east-1", asg) == []
    assert rec == {"autoscaling:DescribePolicies": 1}


def test_asg_denied_policy_read_still_flags_a_fixed_size_group():
    """Fixed size is provable from describe_auto_scaling_groups alone, so the denial changes
    nothing: Min == Max cannot scale out whatever policies are attached."""
    from performance_scanner.scanners import scan_asg_no_headroom

    asg = _FakeASGWithErrors(
        [{"AutoScalingGroupName": "web", "MinSize": 2, "MaxSize": 2}],
        {},
        {"web": _client_error("AccessDenied")},
    )

    from opsybots_agents.refusals import capture_refusals

    with capture_refusals() as rec:
        findings = scan_asg_no_headroom("us-east-1", asg)

    assert [f.resource.ids for f in findings] == [["web"]]
    assert findings[0].resource.total_count == 1
    assert rec == {"autoscaling:DescribePolicies": 1}


def test_asg_denied_policy_read_skips_only_that_group():
    """The rest of the account must still be scanned."""
    from performance_scanner.scanners import scan_asg_no_headroom

    asg = _FakeASGWithErrors(
        [
            {"AutoScalingGroupName": "denied", "MinSize": 1, "MaxSize": 5},
            {"AutoScalingGroupName": "stuck", "MinSize": 3, "MaxSize": 3},
        ],
        {"stuck": [[{"PolicyName": "p"}]]},
        {"denied": _client_error("AccessDenied")},
    )

    from opsybots_agents.refusals import capture_refusals

    with capture_refusals() as rec:
        findings = scan_asg_no_headroom("us-east-1", asg)

    assert [f.resource.ids for f in findings] == [["stuck"]]
    assert rec == {"autoscaling:DescribePolicies": 1}


def test_asg_throttling_is_re_raised_not_swallowed():
    """Throttling is not a permissions boundary. Swallowing it reports a healthy account,
    which is the false all-clear shape the rest of this agent re-raises to avoid."""
    from performance_scanner.scanners import scan_asg_no_headroom

    asg = _FakeASGWithErrors(
        [{"AutoScalingGroupName": "web", "MinSize": 1, "MaxSize": 5}],
        {},
        {"web": _client_error("Throttling")},
    )

    with pytest.raises(ClientError):
        scan_asg_no_headroom("us-east-1", asg)


# --- DynamoDB GSI scaling blind spot (L7) -----------------------------------------------------


class _FakeDDBWithGSIs:
    def __init__(self, tables, gsis_by_table=None, mode="PROVISIONED"):
        self._t = tables
        self._gsis = gsis_by_table or {}
        self._mode = mode

    def get_paginator(self, name):
        assert name == "list_tables"
        return _FakePaginator([{"TableNames": self._t}])

    def describe_table(self, TableName):
        return {
            "Table": {
                "BillingModeSummary": {"BillingMode": self._mode},
                "GlobalSecondaryIndexes": [{"IndexName": g} for g in self._gsis.get(TableName, [])],
            }
        }


_BOTH_TABLE_DIMS = [
    {"ResourceId": "table/orders", "ScalableDimension": "dynamodb:table:ReadCapacityUnits"},
    {"ResourceId": "table/orders", "ScalableDimension": "dynamodb:table:WriteCapacityUnits"},
]


def test_a_table_with_only_write_capacity_scaled_is_flagged():
    """The two table-level dimensions SHARE one ResourceId, so keying the scaled set on
    ResourceId alone made a half-covered table indistinguishable from a fully covered one."""
    from performance_scanner.scanners import scan_dynamodb_provisioned_no_autoscaling

    appscaling = _FakeAppScaling([_BOTH_TABLE_DIMS[1]])
    findings = scan_dynamodb_provisioned_no_autoscaling(
        "us-east-1", _FakeDDBWithGSIs(["orders"]), appscaling
    )
    assert len(findings) == 1 and findings[0].resource.ids == ["table/orders"]


def test_a_fully_scaled_table_with_no_gsi_is_silent():
    """The negative control."""
    from performance_scanner.scanners import scan_dynamodb_provisioned_no_autoscaling

    appscaling = _FakeAppScaling(list(_BOTH_TABLE_DIMS))
    assert (
        scan_dynamodb_provisioned_no_autoscaling(
            "us-east-1", _FakeDDBWithGSIs(["orders"]), appscaling
        )
        == []
    )


def test_an_unscaled_gsi_on_a_fully_scaled_table_is_flagged():
    """GSI targets register under a DISTINCT ResourceId shape the scanner never constructed, so
    a fixed-provisioned index on an auto-scaled table read as fully covered. Enabling GSI auto
    scaling is a separate console action people forget."""
    from performance_scanner.scanners import scan_dynamodb_provisioned_no_autoscaling

    appscaling = _FakeAppScaling(list(_BOTH_TABLE_DIMS))
    findings = scan_dynamodb_provisioned_no_autoscaling(
        "us-east-1", _FakeDDBWithGSIs(["orders"], {"orders": ["by-customer"]}), appscaling
    )
    assert len(findings) == 1
    assert findings[0].resource.ids == ["table/orders/index/by-customer"]


def test_a_fully_scaled_table_and_gsi_is_silent():
    from performance_scanner.scanners import scan_dynamodb_provisioned_no_autoscaling

    appscaling = _FakeAppScaling(
        list(_BOTH_TABLE_DIMS)
        + [
            {
                "ResourceId": "table/orders/index/by-customer",
                "ScalableDimension": "dynamodb:index:ReadCapacityUnits",
            },
            {
                "ResourceId": "table/orders/index/by-customer",
                "ScalableDimension": "dynamodb:index:WriteCapacityUnits",
            },
        ]
    )
    assert (
        scan_dynamodb_provisioned_no_autoscaling(
            "us-east-1", _FakeDDBWithGSIs(["orders"], {"orders": ["by-customer"]}), appscaling
        )
        == []
    )


def test_an_on_demand_table_with_a_gsi_is_still_skipped():
    from performance_scanner.scanners import scan_dynamodb_provisioned_no_autoscaling

    ddb = _FakeDDBWithGSIs(["orders"], {"orders": ["by-customer"]}, mode="PAY_PER_REQUEST")
    assert scan_dynamodb_provisioned_no_autoscaling("us-east-1", ddb, _FakeAppScaling([])) == []


# --- ECS DAEMON services excluded from auto-scaling check (L2) --------------------------------


class _FakeECSWithServices(_FakeECS):
    def __init__(self, clusters, services_by_cluster, strategies=None, describe_error=None):
        super().__init__(clusters, services_by_cluster)
        self._strategies = strategies or {}  # service name -> schedulingStrategy
        self._describe_error = describe_error

    def describe_services(self, cluster, services):
        if self._describe_error is not None:
            raise self._describe_error
        return {
            "services": [
                {
                    "serviceName": s.rsplit("/", 1)[-1],
                    "schedulingStrategy": self._strategies.get(s.rsplit("/", 1)[-1], "REPLICA"),
                }
                for s in services
            ]
        }


def test_an_ecs_daemon_service_is_not_flagged():
    """AWS: with the DAEMON strategy "there is no need to ... use Service Auto Scaling
    policies". schedulingStrategy was never read because DescribeServices was never called, so
    a per-instance sidecar was flagged weekly, forever, for auto scaling it cannot use."""
    from performance_scanner.scanners import scan_ecs_no_autoscaling

    ecs = _FakeECSWithServices(
        ["arn:aws:ecs:us-east-1:1:cluster/prod"],
        {"prod": ["arn:aws:ecs:us-east-1:1:service/prod/log-shipper"]},
        strategies={"log-shipper": "DAEMON"},
    )
    assert scan_ecs_no_autoscaling("us-east-1", ecs, _FakeAppScaling([])) == []


def test_a_replica_service_beside_a_daemon_one_is_still_flagged():
    from performance_scanner.scanners import scan_ecs_no_autoscaling

    ecs = _FakeECSWithServices(
        ["arn:aws:ecs:us-east-1:1:cluster/prod"],
        {
            "prod": [
                "arn:aws:ecs:us-east-1:1:service/prod/log-shipper",
                "arn:aws:ecs:us-east-1:1:service/prod/api",
            ]
        },
        strategies={"log-shipper": "DAEMON"},
    )
    findings = scan_ecs_no_autoscaling("us-east-1", ecs, _FakeAppScaling([]))
    assert len(findings) == 1 and findings[0].resource.ids == ["service/prod/api"]


def test_an_unreadable_describe_services_is_recorded_and_keeps_the_pre_fix_report():
    from botocore.exceptions import ClientError
    from opsybots_agents.refusals import capture_refusals
    from performance_scanner.scanners import scan_ecs_no_autoscaling

    ecs = _FakeECSWithServices(
        ["arn:aws:ecs:us-east-1:1:cluster/prod"],
        {"prod": ["arn:aws:ecs:us-east-1:1:service/prod/api"]},
        describe_error=ClientError(
            {"Error": {"Code": "AccessDeniedException"}}, "DescribeServices"
        ),
    )
    with capture_refusals() as rec:
        findings = scan_ecs_no_autoscaling("us-east-1", ecs, _FakeAppScaling([]))
    assert len(findings) == 1 and findings[0].resource.ids == ["service/prod/api"]
    # Counted per service the refused call covered, so the row can say how much went unread.
    assert rec == {"ecs:DescribeServices": 1}


def test_a_throttled_describe_services_propagates():
    from botocore.exceptions import ClientError
    from performance_scanner.scanners import scan_ecs_no_autoscaling

    ecs = _FakeECSWithServices(
        ["arn:aws:ecs:us-east-1:1:cluster/prod"],
        {"prod": ["arn:aws:ecs:us-east-1:1:service/prod/api"]},
        describe_error=ClientError({"Error": {"Code": "ThrottlingException"}}, "DescribeServices"),
    )
    with pytest.raises(ClientError):
        scan_ecs_no_autoscaling("us-east-1", ecs, _FakeAppScaling([]))


# --- ASG scheduled actions and Cluster Autoscaler tag excluded (L4) ---------------------------


class _FakeASGWithSchedules(_FakeASG):
    def __init__(self, groups, policies_by_group, scheduled_by_group=None, schedule_error=None):
        super().__init__(groups, policies_by_group)
        self._scheduled = scheduled_by_group or {}
        self._schedule_error = schedule_error

    def get_paginator(self, name):
        if name == "describe_scheduled_actions":
            if self._schedule_error is not None:
                raise self._schedule_error
            return _ScheduledActionsPaginator(self._scheduled)
        return super().get_paginator(name)


class _ScheduledActionsPaginator:
    def __init__(self, by_group):
        self._by_group = by_group

    def paginate(self, AutoScalingGroupName):
        return iter([{"ScheduledUpdateGroupActions": self._by_group.get(AutoScalingGroupName, [])}])


def test_a_cluster_autoscaler_managed_group_is_not_flagged():
    """The EKS Cluster Autoscaler controls DesiredCapacity directly, bypassing ScalingPolicies,
    so an EKS node group read as having no headroom. The tag is already in the
    describe_auto_scaling_groups response and needs no new permission."""
    from performance_scanner.scanners import scan_asg_no_headroom

    asg = _FakeASGWithSchedules(
        [
            {
                "AutoScalingGroupName": "eks-nodes",
                "MinSize": 1,
                "MaxSize": 10,
                "Tags": [{"Key": "k8s.io/cluster-autoscaler/enabled", "Value": "true"}],
            }
        ],
        {"eks-nodes": [[]]},
    )
    assert scan_asg_no_headroom("us-east-1", asg) == []


def test_a_schedule_only_group_is_not_flagged():
    """Scheduled scaling adds capacity with no scaling policy at all."""
    from performance_scanner.scanners import scan_asg_no_headroom

    asg = _FakeASGWithSchedules(
        [{"AutoScalingGroupName": "batch", "MinSize": 0, "MaxSize": 20}],
        {"batch": [[]]},
        scheduled_by_group={"batch": [{"ScheduledActionName": "scale-up-weekdays"}]},
    )
    assert scan_asg_no_headroom("us-east-1", asg) == []


def test_a_fixed_size_group_is_flagged_even_with_a_schedule():
    """MinSize == MaxSize cannot grow whatever schedules or policies exist, which is the acute
    half of this check and provable from describe_auto_scaling_groups alone."""
    from performance_scanner.scanners import scan_asg_no_headroom

    asg = _FakeASGWithSchedules(
        [{"AutoScalingGroupName": "fixed", "MinSize": 3, "MaxSize": 3}],
        {"fixed": [[]]},
        scheduled_by_group={"fixed": [{"ScheduledActionName": "nightly"}]},
    )
    findings = scan_asg_no_headroom("us-east-1", asg)
    assert len(findings) == 1 and findings[0].resource.ids == ["fixed"]


def test_a_plain_unscaled_group_is_still_flagged():
    from performance_scanner.scanners import scan_asg_no_headroom

    asg = _FakeASGWithSchedules(
        [{"AutoScalingGroupName": "web", "MinSize": 1, "MaxSize": 5}], {"web": [[]]}
    )
    findings = scan_asg_no_headroom("us-east-1", asg)
    assert len(findings) == 1 and findings[0].resource.ids == ["web"]


def test_an_unreadable_scheduled_action_list_is_recorded_and_keeps_the_pre_fix_report():
    from botocore.exceptions import ClientError
    from opsybots_agents.refusals import capture_refusals
    from performance_scanner.scanners import scan_asg_no_headroom

    asg = _FakeASGWithSchedules(
        [{"AutoScalingGroupName": "web", "MinSize": 1, "MaxSize": 5}],
        {"web": [[]]},
        schedule_error=ClientError(
            {"Error": {"Code": "AccessDeniedException"}}, "DescribeScheduledActions"
        ),
    )
    with capture_refusals() as rec:
        findings = scan_asg_no_headroom("us-east-1", asg)
    assert len(findings) == 1 and findings[0].resource.ids == ["web"]
    assert rec == {"autoscaling:DescribeScheduledActions": 1}


def test_a_throttled_scheduled_action_list_propagates():
    from botocore.exceptions import ClientError
    from performance_scanner.scanners import scan_asg_no_headroom

    asg = _FakeASGWithSchedules(
        [{"AutoScalingGroupName": "web", "MinSize": 1, "MaxSize": 5}],
        {"web": [[]]},
        schedule_error=ClientError(
            {"Error": {"Code": "ThrottlingException"}}, "DescribeScheduledActions"
        ),
    )
    with pytest.raises(ClientError):
        scan_asg_no_headroom("us-east-1", asg)
