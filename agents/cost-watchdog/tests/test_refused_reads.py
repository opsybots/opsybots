# SPDX-License-Identifier: Apache-2.0
"""A read the scan's role was refused is recorded, never passed (#903).

These checks are uncatalogued, so there is one whole-refusal test per scanner function with a
skip site, one-among-many for the per-resource loops, and a throttling-raises test per narrowed
handler pattern. Account-level reads have no handler: the denial propagates and `run_scan`
records it, so those are tested through `run_scan`.
"""

from datetime import datetime, timedelta, timezone

import pytest
from botocore.exceptions import ClientError
from opsybots_agents.refusals import capture_refusals
from opsybots_agents.scanning import PlannedScan, run_scan

from cost_watchdog import scanners

_OLD = datetime.now(timezone.utc) - timedelta(days=900)


def _denied(action, op="Op"):
    return ClientError(
        {
            "Error": {
                "Code": "AccessDeniedException",
                "Message": (
                    "User: arn:aws:iam::123456789012:user/x is not authorized to perform: "
                    f"{action} on resource: *"
                ),
            }
        },
        op,
    )


def _throttled(op="Op"):
    return ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow"}}, op)


class _Paginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        if isinstance(self._pages, Exception):
            raise self._pages
        return iter(self._pages)


class _Fake:
    """Paginators by name (a page list or an exception), methods by name (a callable)."""

    def __init__(self, paginators=None, **methods):
        self._paginators = paginators or {}
        for name, fn in methods.items():
            setattr(self, name, fn)

    def get_paginator(self, name):
        return _Paginator(self._paginators[name])


def _cloudwatch(refused_ids, points=None):
    """get_metric_statistics refuses the listed dimension values and returns `points` otherwise."""

    def get_metric_statistics(**kwargs):
        value = kwargs["Dimensions"][0]["Value"]
        if value in refused_ids:
            raise _denied("cloudwatch:GetMetricStatistics", "GetMetricStatistics")
        return {"Datapoints": points if points is not None else []}

    return _Fake(get_metric_statistics=get_metric_statistics)


def _throttled_cloudwatch():
    def get_metric_statistics(**kwargs):
        raise _throttled("GetMetricStatistics")

    return _Fake(get_metric_statistics=get_metric_statistics)


# ------------------------------ account-level reads ------------------------------
# No handler: the denial propagates and run_scan records it under the IAM action in the message.


def _ga(err):
    return scanners.scan_global_accelerator_no_endpoints(
        "us-east-1", _Fake({"list_accelerators": err})
    )


def _amplify(err):
    return scanners.scan_amplify_stale_apps("us-east-1", _Fake({"list_apps": err}))


def _qs_dashboards(err):
    return scanners.scan_quicksight_stale_dashboards(
        "123456789012", _Fake({"list_dashboards": err})
    )


def _qs_datasets(err):
    return scanners.scan_quicksight_stale_datasets("123456789012", _Fake({"list_data_sets": err}))


def _qs_users(err):
    return scanners.scan_quicksight_user_inventory("123456789012", _Fake({"list_users": err}))


def _top_spenders(err):
    def get_cost_and_usage(**kwargs):
        raise err

    return scanners.scan_top_spenders(
        "us-east-1", _Fake(get_cost_and_usage=get_cost_and_usage), "a", "b"
    )


_ACCOUNT_LEVEL = [
    (_ga, "globalaccelerator:ListAccelerators"),
    (_amplify, "amplify:ListApps"),
    (_qs_dashboards, "quicksight:ListDashboards"),
    (_qs_datasets, "quicksight:ListDataSets"),
    (_qs_users, "quicksight:ListUsers"),
    (_top_spenders, "ce:GetCostAndUsage"),
]


@pytest.mark.parametrize(("scan", "action"), _ACCOUNT_LEVEL)
def test_a_refused_account_level_read_is_recorded_not_passed(scan, action):
    r = run_scan(PlannedScan("c", None, lambda: scan(_denied(action))))
    assert r.findings == [] and r.error is None
    assert r.unread == {action: 1}


@pytest.mark.parametrize(("scan", "action"), _ACCOUNT_LEVEL)
def test_a_throttled_account_level_read_is_a_scanner_error(scan, action):
    r = run_scan(PlannedScan("c", None, lambda: scan(_throttled())))
    assert r.error is not None and r.error_kind == "ClientError"
    assert r.unread == {}


# ------------------------------ per-resource reads ------------------------------


def _nat(cw, ids):
    ec2 = _Fake(
        {
            "describe_nat_gateways": [
                {"NatGateways": [{"NatGatewayId": i, "VpcId": "v", "SubnetId": "s"} for i in ids]}
            ]
        }
    )
    return scanners.scan_idle_nat_gateways("us-east-1", ec2, cw)


_ZERO = [{"Sum": 0.0}]


def test_nat_every_metric_refused_reports_nothing_and_records_each():
    with capture_refusals() as unread:
        assert _nat(_cloudwatch({"nat-1", "nat-2"}, _ZERO), ["nat-1", "nat-2"]) == []
    assert unread == {"cloudwatch:GetMetricStatistics": 2}


def test_nat_one_refused_gateway_does_not_hide_the_readable_one():
    with capture_refusals() as unread:
        findings = _nat(_cloudwatch({"nat-1"}, _ZERO), ["nat-1", "nat-2"])
    assert [f.resource.ids for f in findings] == [["nat-2"]]
    assert unread == {"cloudwatch:GetMetricStatistics": 1}


def _rds_instances(ids, **extra):
    return [
        {
            "DBInstanceIdentifier": i,
            "DBInstanceArn": f"arn:aws:rds:us-east-1:123456789012:db:{i}",
            "DBInstanceClass": "db.m5.large",
            "Engine": "postgres",
            "MultiAZ": True,
            "AllocatedStorage": 100,
            **extra,
        }
        for i in ids
    ]


def _rds(ids, **extra):
    return {
        "describe_db_instances": [{"DBInstances": _rds_instances(ids, **extra)}],
        "describe_orderable_db_instance_options": [{"OrderableDBInstanceOptions": []}],
    }


def _tags(refused_ids):
    def list_tags_for_resource(ResourceName):
        if ResourceName.rsplit(":", 1)[-1] in refused_ids:
            raise _denied("rds:ListTagsForResource", "ListTagsForResource")
        return {"TagList": [{"Key": "env", "Value": "dev"}]}

    return list_tags_for_resource


def test_rds_multiaz_every_tag_read_refused_is_recorded_for_each():
    rds = _Fake(_rds(["db-1", "db-2"]), list_tags_for_resource=_tags({"db-1", "db-2"}))
    with capture_refusals() as unread:
        scanners.scan_rds_multiaz_nonprod("us-east-1", rds)
    assert unread == {"rds:ListTagsForResource": 2}


def test_rds_multiaz_one_refused_tag_read_leaves_the_other_instance_judged():
    rds = _Fake(_rds(["prod-1", "db-2"]), list_tags_for_resource=_tags({"prod-1"}))
    with capture_refusals() as unread:
        findings = scanners.scan_rds_multiaz_nonprod("us-east-1", rds)
    assert [f.resource.ids for f in findings] == [["db-2"]]
    assert unread == {"rds:ListTagsForResource": 1}


def test_rds_multiaz_refused_tag_read_still_judges_a_name_that_matches_non_prod():
    rds = _Fake(_rds(["dev-1"]), list_tags_for_resource=_tags({"dev-1"}))
    with capture_refusals() as unread:
        findings = scanners.scan_rds_multiaz_nonprod("us-east-1", rds)
    assert [f.resource.ids for f in findings] == [["dev-1"]]
    assert unread == {"rds:ListTagsForResource": 1}


def test_rds_multiaz_refused_tag_read_does_not_report_a_name_that_does_not_match():
    rds = _Fake(_rds(["prod-1"]), list_tags_for_resource=_tags({"prod-1"}))
    with capture_refusals() as unread:
        assert scanners.scan_rds_multiaz_nonprod("us-east-1", rds) == []
    assert unread == {"rds:ListTagsForResource": 1}


def test_rds_multiaz_throttled_tag_read_raises():
    def throttled(ResourceName):
        raise _throttled("ListTagsForResource")

    rds = _Fake(_rds(["db-1"]), list_tags_for_resource=throttled)
    with pytest.raises(ClientError):
        scanners.scan_rds_multiaz_nonprod("us-east-1", rds)


def _oversized(cw, ids):
    return scanners.scan_rds_oversized_storage("us-east-1", _Fake(_rds(ids)), cw)


_FREE = [{"Average": 95 * 1024**3}]


def test_rds_oversized_every_metric_refused_reports_nothing_and_records_each():
    with capture_refusals() as unread:
        assert _oversized(_cloudwatch({"db-1", "db-2"}, _FREE), ["db-1", "db-2"]) == []
    assert unread == {"cloudwatch:GetMetricStatistics": 2}


def test_rds_oversized_one_refused_instance_does_not_hide_the_readable_one():
    with capture_refusals() as unread:
        findings = _oversized(_cloudwatch({"db-1"}, _FREE), ["db-1", "db-2"])
    assert [f.resource.ids for f in findings] == [["db-2"]]
    assert unread == {"cloudwatch:GetMetricStatistics": 1}


def test_rds_oversized_throttled_metric_raises():
    with pytest.raises(ClientError):
        _oversized(_throttled_cloudwatch(), ["db-1"])


def _idle_cpu(cw, ids):
    return scanners.scan_rds_idle_cpu("us-east-1", _Fake(_rds(ids)), cw)


_LOW_CPU = [{"Maximum": 1.0, "Average": 0.5}]


def test_rds_idle_cpu_every_metric_refused_reports_nothing_and_records_each():
    with capture_refusals() as unread:
        assert _idle_cpu(_cloudwatch({"db-1", "db-2"}, _LOW_CPU), ["db-1", "db-2"]) == []
    assert unread == {"cloudwatch:GetMetricStatistics": 2}


def test_rds_idle_cpu_one_refused_instance_does_not_hide_the_readable_one():
    with capture_refusals() as unread:
        findings = _idle_cpu(_cloudwatch({"db-1"}, _LOW_CPU), ["db-1", "db-2"])
    assert [f.resource.ids for f in findings] == [["db-2"]]
    assert unread == {"cloudwatch:GetMetricStatistics": 1}


def test_rds_idle_cpu_throttled_metric_raises():
    with pytest.raises(ClientError):
        _idle_cpu(_throttled_cloudwatch(), ["db-1"])


def test_nat_throttled_metric_raises():
    with pytest.raises(ClientError):
        _nat(_throttled_cloudwatch(), ["nat-1"])


def _transfer(cw, ids):
    transfer = _Fake(
        {"list_servers": [{"Servers": [{"ServerId": i, "Protocols": ["SFTP"]} for i in ids]}]}
    )
    return scanners.scan_transfer_family_idle("us-east-1", transfer, cw)


def _transfer_cloudwatch(refused_ids):
    def get_metric_statistics(**kwargs):
        if kwargs["Dimensions"][0]["Value"] in refused_ids:
            raise _denied("cloudwatch:GetMetricStatistics", "GetMetricStatistics")
        return {"Datapoints": _ZERO}

    return _Fake(get_metric_statistics=get_metric_statistics)


def test_transfer_every_metric_refused_reports_nothing_and_records_each_read():
    with capture_refusals() as unread:
        assert _transfer(_transfer_cloudwatch({"s-1", "s-2"}), ["s-1", "s-2"]) == []
    # Two servers, two metrics each.
    assert unread == {"cloudwatch:GetMetricStatistics": 4}


def test_transfer_one_refused_server_does_not_hide_the_readable_one():
    with capture_refusals() as unread:
        findings = _transfer(_transfer_cloudwatch({"s-1"}), ["s-1", "s-2"])
    assert [f.resource.ids for f in findings] == [["s-2"]]
    assert unread == {"cloudwatch:GetMetricStatistics": 2}


def test_transfer_throttled_metric_raises():
    with pytest.raises(ClientError):
        _transfer(_throttled_cloudwatch(), ["s-1"])


def _ecs(list_services, describe_services, clusters=("c-1",)):
    ecs = _Fake(
        {
            "list_clusters": [
                {
                    "clusterArns": [
                        f"arn:aws:ecs:us-east-1:123456789012:cluster/{c}" for c in clusters
                    ]
                }
            ]
        }
    )
    ecs.get_paginator = _ecs_paginator(clusters, list_services)
    ecs.describe_services = describe_services
    return scanners.scan_ecs_idle_services("us-east-1", ecs)


def _ecs_paginator(clusters, list_services):
    arns = [f"arn:aws:ecs:us-east-1:123456789012:cluster/{c}" for c in clusters]

    def get_paginator(name):
        if name == "list_clusters":
            return _Paginator([{"clusterArns": arns}])

        class _Services:
            def paginate(self, cluster):
                return list_services(cluster)

        return _Services()

    return get_paginator


def _idle_service(name):
    return {
        "serviceName": name,
        "status": "ACTIVE",
        "desiredCount": 0,
        "runningCount": 0,
        "createdAt": _OLD,
    }


def test_ecs_every_list_services_refused_reports_nothing_and_records_each():
    def list_services(cluster):
        raise _denied("ecs:ListServices", "ListServices")

    with capture_refusals() as unread:
        assert _ecs(list_services, None, clusters=("c-1", "c-2")) == []
    assert unread == {"ecs:ListServices": 2}


def test_ecs_one_refused_cluster_does_not_hide_the_readable_one():
    def list_services(cluster):
        if cluster.endswith("c-1"):
            raise _denied("ecs:ListServices", "ListServices")
        return iter([{"serviceArns": ["svc-arn"]}])

    def describe_services(cluster, services):
        return {"services": [_idle_service("web")]}

    with capture_refusals() as unread:
        findings = _ecs(list_services, describe_services, clusters=("c-1", "c-2"))
    assert len(findings) == 1 and "c-2" in findings[0].evidence.raw[0]["cluster"]
    assert unread == {"ecs:ListServices": 1}


def test_ecs_refused_describe_services_is_recorded():
    def list_services(cluster):
        return iter([{"serviceArns": ["svc-arn"]}])

    def describe_services(cluster, services):
        raise _denied("ecs:DescribeServices", "DescribeServices")

    with capture_refusals() as unread:
        assert _ecs(list_services, describe_services) == []
    assert unread == {"ecs:DescribeServices": 1}


@pytest.mark.parametrize("which", ["list", "describe"])
def test_ecs_throttled_read_raises(which):
    def list_services(cluster):
        if which == "list":
            raise _throttled("ListServices")
        return iter([{"serviceArns": ["svc-arn"]}])

    def describe_services(cluster, services):
        raise _throttled("DescribeServices")

    with pytest.raises(ClientError):
        _ecs(list_services, describe_services)


def _amplify_with_branches(branch_errors, app_ids):
    apps = [{"appId": i, "name": i, "updateTime": _OLD} for i in app_ids]

    class _Branches:
        def paginate(self, appId):
            if appId in branch_errors:
                raise branch_errors[appId]
            return iter([{"branches": [{"updateTime": _OLD}]}])

    amplify = _Fake({"list_apps": [{"apps": apps}]})
    plain = amplify.get_paginator
    amplify.get_paginator = lambda name: _Branches() if name == "list_branches" else plain(name)
    return scanners.scan_amplify_stale_apps("us-east-1", amplify)


def test_amplify_every_branch_read_refused_is_recorded_for_each():
    denied = _denied("amplify:ListBranches", "ListBranches")
    with capture_refusals() as unread:
        assert _amplify_with_branches({"a1": denied, "a2": denied}, ["a1", "a2"]) == []
    assert unread == {"amplify:ListBranches": 2}


def test_amplify_one_refused_branch_read_leaves_the_other_app_judged():
    with capture_refusals() as unread:
        findings = _amplify_with_branches(
            {"a1": _denied("amplify:ListBranches", "ListBranches")}, ["a1", "a2"]
        )
    # The refused app is unknown, not stale; only the readable app is judged.
    assert findings[0].resource.ids == ["a2"]
    assert unread == {"amplify:ListBranches": 1}


def test_amplify_throttled_branch_read_raises():
    with pytest.raises(ClientError):
        _amplify_with_branches({"a1": _throttled("ListBranches")}, ["a1"])


# ------------------------------ QuickSight not subscribed ------------------------------


def _coded(code):
    return ClientError({"Error": {"Code": code, "Message": "not subscribed"}}, "Op")


@pytest.mark.parametrize(
    ("scan", "code"),
    [
        (_qs_dashboards, "UnsupportedUserEditionException"),
        (_qs_datasets, "UnsupportedUserEditionException"),
        (_qs_users, "ResourceNotFoundException"),
    ],
)
def test_a_quicksight_not_subscribed_answer_returns_nothing_and_records_nothing(scan, code):
    with capture_refusals() as unread:
        assert scan(_coded(code)) == []
    assert unread == {}


def test_a_denied_list_users_is_still_a_refusal_even_when_the_message_names_a_region():
    err = ClientError(
        {
            "Error": {
                "Code": "AccessDeniedException",
                "Message": (
                    "User: arn:aws:iam::123456789012:user/x is not authorized to perform: "
                    "quicksight:ListUsers; identity region us-east-1"
                ),
            }
        },
        "ListUsers",
    )
    r = run_scan(PlannedScan("c", None, lambda: _qs_users(err)))
    assert r.findings == [] and r.error is None
    assert sum(r.unread.values()) == 1
