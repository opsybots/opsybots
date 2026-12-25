# SPDX-License-Identifier: Apache-2.0
from cost_watchdog.scanners import scan_transfer_family_idle


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _FakeTransfer:
    def __init__(self, servers):
        self._servers = servers

    def get_paginator(self, name):
        assert name == "list_servers"
        return _FakePaginator([{"Servers": self._servers}])


class _FakeCW:
    """Serves a per-metric total, so BytesIn and BytesOut can disagree."""

    def __init__(self, totals):
        self._totals = totals  # dict metric name -> Sum

    def get_metric_statistics(self, **kwargs):
        value = self._totals.get(kwargs["MetricName"])
        if value is None:
            return {"Datapoints": []}
        return {"Datapoints": [{"Sum": value}]}


def _server(sid="s-1"):
    return {"ServerId": sid, "Protocols": ["SFTP"], "State": "ONLINE"}


def test_download_only_server_is_not_idle():
    """A partner-pull server has BytesIn 0 and BytesOut above zero. Reading BytesIn alone
    reported it idle and recommended deleting a live file server."""
    transfer = _FakeTransfer([_server()])
    cw = _FakeCW({"BytesIn": 0.0, "BytesOut": 4096.0})
    assert scan_transfer_family_idle("us-east-1", transfer, cw) == []


def test_upload_only_server_is_not_idle():
    transfer = _FakeTransfer([_server()])
    cw = _FakeCW({"BytesIn": 4096.0, "BytesOut": 0.0})
    assert scan_transfer_family_idle("us-east-1", transfer, cw) == []


def test_a_server_with_no_traffic_in_either_direction_is_still_flagged():
    """The negative control: the check still has to do its job."""
    transfer = _FakeTransfer([_server()])
    cw = _FakeCW({"BytesIn": 0.0, "BytesOut": 0.0})
    findings = scan_transfer_family_idle("us-east-1", transfer, cw)
    assert len(findings) == 1
    assert findings[0].resource.ids == ["s-1"]


def test_a_metric_read_failure_does_not_report_the_server_idle():
    """An empty Datapoints list is not a zero. Treating it as one would report a server
    idle because CloudWatch had nothing to say about it."""
    transfer = _FakeTransfer([_server()])
    cw = _FakeCW({})
    assert scan_transfer_family_idle("us-east-1", transfer, cw) == []
