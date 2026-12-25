# SPDX-License-Identifier: Apache-2.0
"""Covers the five cost-watchdog call sites converted from a single-shot AWS call to a
paginator (DMS instances/tasks, Transfer Family servers, Global Accelerator listeners
and endpoint groups). Every multi-page fake splits data across two pages, with the
interesting item on page two, so a fake that silently only reads page one fails these
tests rather than passing vacuously.
"""

import pytest
from botocore.exceptions import ClientError
from opsybots_agents.refusals import capture_refusals
from opsybots_agents.scanning import PlannedScan, run_scan

from cost_watchdog.scanners import (
    scan_dms_idle_replication_instances,
    scan_global_accelerator_no_endpoints,
    scan_transfer_family_idle,
    scan_unassociated_waf_acls,
)


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _RaisingPaginator:
    """get_paginator() itself must never raise; the error only surfaces once the
    caller starts iterating pages, matching real botocore paginator behavior."""

    def __init__(self, error):
        self._error = error

    def paginate(self, **kwargs):
        def _pages():
            raise self._error
            yield  # pragma: no cover - unreachable, keeps this a generator function

        return _pages()


def _client_error(code, op):
    return ClientError({"Error": {"Code": code, "Message": "x"}}, op)


def _denied(action, op):
    return ClientError(
        {
            "Error": {
                "Code": "AccessDeniedException",
                "Message": f"User: arn:aws:iam::123456789012:user/x is not authorized to perform: {action} on resource: *",
            }
        },
        op,
    )


# --------------------- DMS ---------------------


def _dms_instance(identifier):
    return {
        "ReplicationInstanceArn": f"arn:aws:dms:us-east-1:1:rep:{identifier}",
        "ReplicationInstanceIdentifier": identifier,
        "ReplicationInstanceClass": "dms.t3.medium",
        "ReplicationInstanceStatus": "available",
    }


class _FakeDms:
    def __init__(self, instance_pages, task_pages=None, instances_error=None, tasks_error=None):
        self._instance_pages = instance_pages
        self._task_pages = task_pages if task_pages is not None else [{"ReplicationTasks": []}]
        self._instances_error = instances_error
        self._tasks_error = tasks_error

    def get_paginator(self, name):
        if name == "describe_replication_instances":
            if self._instances_error is not None:
                return _RaisingPaginator(self._instances_error)
            return _FakePaginator(self._instance_pages)
        if name == "describe_replication_tasks":
            if self._tasks_error is not None:
                return _RaisingPaginator(self._tasks_error)
            return _FakePaginator(self._task_pages)
        raise AssertionError(f"unexpected paginator {name}")


def test_dms_idle_reads_instances_across_two_pages():
    instance_pages = [
        {"ReplicationInstances": [_dms_instance("dms-a")]},
        {"ReplicationInstances": [_dms_instance("dms-b")]},
    ]
    dms = _FakeDms(instance_pages)
    findings = scan_dms_idle_replication_instances("us-east-1", dms)
    assert len(findings) == 1
    # A single-shot call would only ever see dms-a (page one); dms-b lives on page two.
    assert set(findings[0].resource.ids) == {"dms-a", "dms-b"}


def test_dms_task_on_second_page_marks_instance_busy():
    instance = _dms_instance("dms-a")
    instance_pages = [{"ReplicationInstances": [instance]}]
    task_pages = [
        {"ReplicationTasks": []},
        {
            "ReplicationTasks": [
                {
                    "ReplicationInstanceArn": instance["ReplicationInstanceArn"],
                    "Status": "running",
                }
            ]
        },
    ]
    dms = _FakeDms(instance_pages, task_pages=task_pages)
    findings = scan_dms_idle_replication_instances("us-east-1", dms)
    # The busy task lives on page two of describe_replication_tasks; reading only
    # page one would miss it and wrongly report dms-a as idle.
    assert findings == []


def test_dms_refused_task_list_reports_nothing_and_is_recorded():
    """Without the task list every instance would read idle, a delete recommendation made on a
    read that never happened."""
    instance_pages = [{"ReplicationInstances": [_dms_instance("dms-a")]}]
    dms = _FakeDms(
        instance_pages,
        tasks_error=_denied("dms:DescribeReplicationTasks", "DescribeReplicationTasks"),
    )
    with capture_refusals() as unread:
        assert scan_dms_idle_replication_instances("us-east-1", dms) == []
    assert unread == {"dms:DescribeReplicationTasks": 1}


def test_dms_throttled_task_list_raises():
    dms = _FakeDms(
        [{"ReplicationInstances": [_dms_instance("dms-a")]}],
        tasks_error=_client_error("ThrottlingException", "DescribeReplicationTasks"),
    )
    with pytest.raises(ClientError):
        scan_dms_idle_replication_instances("us-east-1", dms)


def test_dms_returns_empty_on_opt_in_required():
    dms = _FakeDms(
        [{"ReplicationInstances": []}],
        instances_error=_client_error("OptInRequired", "DescribeReplicationInstances"),
    )
    assert scan_dms_idle_replication_instances("us-east-1", dms) == []


def test_dms_access_denied_is_recorded_not_passed():
    dms = _FakeDms(
        [{"ReplicationInstances": []}],
        instances_error=_client_error("AccessDeniedException", "DescribeReplicationInstances"),
    )
    with capture_refusals() as unread:
        assert scan_dms_idle_replication_instances("us-east-1", dms) == []
    assert unread == {"dms:DescribeReplicationInstances": 1}


def test_dms_opt_in_required_records_nothing():
    dms = _FakeDms(
        [{"ReplicationInstances": []}],
        instances_error=_client_error("OptInRequired", "DescribeReplicationInstances"),
    )
    with capture_refusals() as unread:
        assert scan_dms_idle_replication_instances("us-east-1", dms) == []
    assert unread == {}


def test_dms_reraises_other_client_errors():
    dms = _FakeDms(
        [{"ReplicationInstances": []}],
        instances_error=_client_error("ThrottlingException", "DescribeReplicationInstances"),
    )
    with pytest.raises(ClientError):
        scan_dms_idle_replication_instances("us-east-1", dms)


# --------------------- Transfer Family ---------------------


class _FakeTransfer:
    def __init__(self, server_pages, error=None):
        self._server_pages = server_pages
        self._error = error

    def get_paginator(self, name):
        assert name == "list_servers"
        if self._error is not None:
            return _RaisingPaginator(self._error)
        return _FakePaginator(self._server_pages)


class _FakeCloudWatchAlwaysZero:
    # A REAL zero datapoint, not an empty list, is deliberate. To
    # scan_transfer_family_idle an empty Datapoints list means UNKNOWN (no data), not zero,
    # so an empty list here would make both servers read as unknown and skip the idle check
    # entirely, silently turning this into a test that no longer exercises pagination.
    def get_metric_statistics(self, **kwargs):
        return {"Datapoints": [{"Sum": 0.0}]}


def test_transfer_family_idle_reads_servers_across_two_pages():
    server_pages = [
        {"Servers": [{"ServerId": "s-1", "Protocols": ["SFTP"], "State": "ONLINE"}]},
        {"Servers": [{"ServerId": "s-2", "Protocols": ["FTPS"], "State": "ONLINE"}]},
    ]
    transfer = _FakeTransfer(server_pages)
    findings = scan_transfer_family_idle("us-east-1", transfer, _FakeCloudWatchAlwaysZero())
    assert len(findings) == 1
    # s-2 lives on page two; a single-shot call would only ever see s-1.
    assert set(findings[0].resource.ids) == {"s-1", "s-2"}


def test_transfer_family_denied_list_servers_is_recorded_not_passed():
    transfer = _FakeTransfer(
        [{"Servers": []}], error=_denied("transfer:ListServers", "ListServers")
    )
    r = run_scan(
        PlannedScan(
            "transfer",
            None,
            lambda: scan_transfer_family_idle("us-east-1", transfer, _FakeCloudWatchAlwaysZero()),
        )
    )
    assert r.findings == [] and r.error is None
    assert r.unread == {"transfer:ListServers": 1}


def test_transfer_family_throttled_list_servers_raises():
    transfer = _FakeTransfer(
        [{"Servers": []}], error=_client_error("ThrottlingException", "ListServers")
    )
    with pytest.raises(ClientError):
        scan_transfer_family_idle("us-east-1", transfer, _FakeCloudWatchAlwaysZero())


# --------------------- Global Accelerator ---------------------

_ACCEL_ARN = "arn:aws:globalaccelerator::123456789012:accelerator/abc"
_LISTENER1_ARN = "arn:aws:globalaccelerator::123456789012:listener/l1"
_LISTENER2_ARN = "arn:aws:globalaccelerator::123456789012:listener/l2"


class _FakeGa:
    def __init__(
        self,
        listener_pages_by_accel=None,
        endpoint_group_pages_by_listener=None,
        listeners_error=None,
        endpoint_groups_error_for=None,
    ):
        self._listener_pages_by_accel = listener_pages_by_accel or {}
        self._endpoint_group_pages_by_listener = endpoint_group_pages_by_listener or {}
        self._listeners_error = listeners_error
        self._endpoint_groups_error_for = endpoint_groups_error_for or set()

    def get_paginator(self, name):
        if name == "list_accelerators":
            return _FakePaginator(
                [
                    {
                        "Accelerators": [
                            {"AcceleratorArn": _ACCEL_ARN, "Status": "DEPLOYED", "Name": "ga-1"}
                        ]
                    }
                ]
            )
        if name == "list_listeners":
            if self._listeners_error is not None:
                return _RaisingPaginator(self._listeners_error)
            return _AccelKeyedPaginator(self._listener_pages_by_accel, "AcceleratorArn")
        if name == "list_endpoint_groups":
            return _ListenerKeyedEndpointGroupPaginator(
                self._endpoint_group_pages_by_listener, self._endpoint_groups_error_for
            )
        raise AssertionError(f"unexpected paginator {name}")


class _AccelKeyedPaginator:
    def __init__(self, pages_by_accel, key):
        self._pages_by_accel = pages_by_accel
        self._key = key

    def paginate(self, **kwargs):
        return iter(self._pages_by_accel.get(kwargs[self._key], []))


class _ListenerKeyedEndpointGroupPaginator:
    def __init__(self, pages_by_listener, error_for):
        self._pages_by_listener = pages_by_listener
        self._error_for = error_for

    def paginate(self, **kwargs):
        listener_arn = kwargs["ListenerArn"]
        if listener_arn in self._error_for:

            def _pages():
                raise _denied("globalaccelerator:ListEndpointGroups", "ListEndpointGroups")
                yield  # pragma: no cover - unreachable, keeps this a generator function

            return _pages()
        return iter(self._pages_by_listener.get(listener_arn, [{"EndpointGroups": []}]))


def test_global_accelerator_reads_listeners_across_two_pages_and_finds_endpoint():
    # listener2 (with the only endpoint) lives on page two of list_listeners; a
    # single-shot call would only ever see listener1 and wrongly flag ga-1 as empty.
    ga = _FakeGa(
        listener_pages_by_accel={
            _ACCEL_ARN: [
                {"Listeners": [{"ListenerArn": _LISTENER1_ARN}]},
                {"Listeners": [{"ListenerArn": _LISTENER2_ARN}]},
            ]
        },
        endpoint_group_pages_by_listener={
            _LISTENER1_ARN: [{"EndpointGroups": []}],
            _LISTENER2_ARN: [
                {"EndpointGroups": [{"EndpointDescriptions": [{"EndpointId": "e-1"}]}]}
            ],
        },
    )
    assert scan_global_accelerator_no_endpoints("us-east-1", ga) == []


def test_global_accelerator_reads_endpoint_groups_across_two_pages():
    # The one endpoint lives on page two of list_endpoint_groups for the sole listener.
    ga = _FakeGa(
        listener_pages_by_accel={_ACCEL_ARN: [{"Listeners": [{"ListenerArn": _LISTENER1_ARN}]}]},
        endpoint_group_pages_by_listener={
            _LISTENER1_ARN: [
                {"EndpointGroups": [{"EndpointDescriptions": []}]},
                {"EndpointGroups": [{"EndpointDescriptions": [{"EndpointId": "e-2"}]}]},
            ]
        },
    )
    assert scan_global_accelerator_no_endpoints("us-east-1", ga) == []


def test_global_accelerator_refused_listeners_is_unknown_not_empty():
    """An accelerator whose listeners were never read must not be reported as having none."""
    ga = _FakeGa(listeners_error=_denied("globalaccelerator:ListListeners", "ListListeners"))
    with capture_refusals() as unread:
        assert scan_global_accelerator_no_endpoints("us-east-1", ga) == []
    assert unread == {"globalaccelerator:ListListeners": 1}


def test_global_accelerator_throttled_listeners_raises():
    ga = _FakeGa(listeners_error=_client_error("ThrottlingException", "ListListeners"))
    with pytest.raises(ClientError):
        scan_global_accelerator_no_endpoints("us-east-1", ga)


def test_global_accelerator_refused_endpoint_groups_is_unknown_not_empty():
    ga = _FakeGa(
        listener_pages_by_accel={_ACCEL_ARN: [{"Listeners": [{"ListenerArn": _LISTENER1_ARN}]}]},
        endpoint_groups_error_for={_LISTENER1_ARN},
    )
    with capture_refusals() as unread:
        assert scan_global_accelerator_no_endpoints("us-east-1", ga) == []
    assert unread == {"globalaccelerator:ListEndpointGroups": 1}


# --------------------- WAFv2 ---------------------
#
# wafv2.list_web_acls pages with NextMarker and botocore ships NO paginator for it, so Check 9
# could not see this call at all until the (service, operation) supplement landed (#299). It had
# no test of any kind before this, so these also cover the scanner's own logic.


def _waf_acl(name):
    return {"Name": name, "ARN": f"arn:aws:wafv2:us-east-1:1:regional/webacl/{name}/id"}


class _FakeWafv2:
    """Serves list_web_acls as NextMarker-driven pages; associations are looked up per ACL.

    Models the token protocol rather than a paginator, because there is no paginator to model.
    """

    def __init__(self, acl_pages, associated=(), list_error=None):
        self._pages = acl_pages
        self._associated = set(associated)
        self._list_error = list_error
        self.markers_seen = []

    def list_web_acls(self, **kwargs):
        if self._list_error:
            raise self._list_error
        marker = kwargs.get("NextMarker")
        self.markers_seen.append(marker)
        idx = 0 if marker is None else int(marker)
        out = {"WebACLs": self._pages[idx]}
        if idx + 1 < len(self._pages):
            out["NextMarker"] = str(idx + 1)
        return out

    def list_resources_for_web_acl(self, WebACLArn, ResourceType):
        if WebACLArn in self._associated:
            return {"ResourceArns": [f"{WebACLArn}/attached"]}
        return {"ResourceArns": []}


def test_waf_reads_an_unassociated_acl_on_page_two():
    attached, orphan = _waf_acl("attached"), _waf_acl("orphan")
    waf = _FakeWafv2([[attached], [orphan]], associated=[attached["ARN"]])

    findings = scan_unassociated_waf_acls("us-east-1", waf)

    assert len(findings) == 1
    assert findings[0].resource.ids == [orphan["ARN"]]
    assert waf.markers_seen == [None, "1"], "did not follow NextMarker to page two"


def test_waf_counts_orphans_across_every_page():
    p1, p2 = _waf_acl("orphan-1"), _waf_acl("orphan-2")
    waf = _FakeWafv2([[p1], [p2]])

    findings = scan_unassociated_waf_acls("us-east-1", waf)

    assert findings[0].resource.total_count == 2
    assert "2 REGIONAL WAF Web ACLs" in findings[0].title


def test_waf_ignores_an_associated_acl():
    acl = _waf_acl("busy")
    waf = _FakeWafv2([[acl]], associated=[acl["ARN"]])

    assert scan_unassociated_waf_acls("us-east-1", waf) == []


def test_waf_denied_list_call_is_recorded_not_passed():
    waf = _FakeWafv2([[]], list_error=_denied("wafv2:ListWebACLs", "ListWebACLs"))

    r = run_scan(PlannedScan("waf", None, lambda: scan_unassociated_waf_acls("us-east-1", waf)))

    assert r.findings == [] and r.error is None
    assert r.unread == {"wafv2:ListWebACLs": 1}


def test_waf_throttled_list_call_raises():
    waf = _FakeWafv2([[]], list_error=_client_error("ThrottlingException", "ListWebACLs"))

    with pytest.raises(ClientError):
        scan_unassociated_waf_acls("us-east-1", waf)


def test_waf_stops_when_the_marker_stops_advancing():
    class _StuckWaf:
        def __init__(self):
            self.calls = 0

        def list_web_acls(self, **kwargs):
            self.calls += 1
            return {"WebACLs": [], "NextMarker": "same"}

    waf = _StuckWaf()

    assert scan_unassociated_waf_acls("us-east-1", waf) == []
    assert waf.calls <= 2
