# SPDX-License-Identifier: Apache-2.0
from datetime import date

from sunset_scanner.scanners.runtime import scan_lambda_runtimes


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _FakeLambda:
    def __init__(self, functions):
        self._functions = functions

    def get_paginator(self, name):
        assert name == "list_functions"
        return _FakePaginator([{"Functions": self._functions}])


TABLE = {"python3.7": date(2023, 12, 4), "nodejs20.x": date(2027, 1, 1)}


def test_past_deprecation_runtime_is_critical_forced():
    lam = _FakeLambda([{"FunctionName": "prod-api", "Runtime": "python3.7"}])
    findings = scan_lambda_runtimes("us-east-1", lam, now=date(2026, 1, 1), table=TABLE)
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == "critical"  # past + forced
    assert f.resource.ids == ["prod-api"]
    assert f.metadata["forced"] is True and f.metadata["days_until"] < 0


def test_upcoming_runtime_bands_by_days():
    # deprecates ~365 days out -> low (>180)
    lam = _FakeLambda([{"FunctionName": "svc", "Runtime": "nodejs20.x"}])
    findings = scan_lambda_runtimes("us-east-1", lam, now=date(2026, 1, 1), table=TABLE)
    assert len(findings) == 1 and findings[0].severity == "low"


def test_current_runtime_is_empty():
    lam = _FakeLambda([{"FunctionName": "svc", "Runtime": "python3.13"}])
    assert scan_lambda_runtimes("us-east-1", lam, now=date(2026, 1, 1), table=TABLE) == []


def test_groups_multiple_functions_by_runtime():
    lam = _FakeLambda(
        [
            {"FunctionName": "a", "Runtime": "python3.7"},
            {"FunctionName": "b", "Runtime": "python3.7"},
        ]
    )
    findings = scan_lambda_runtimes("us-east-1", lam, now=date(2026, 1, 1), table=TABLE)
    assert len(findings) == 1 and sorted(findings[0].resource.ids) == ["a", "b"]


def test_a_newly_added_deprecated_runtime_is_flagged_against_the_real_table():
    """Against the SHIPPED table, not the test stub: the defect was the table's contents, so a
    test that passes its own table cannot see it."""
    from sunset_scanner.eol_tables import LAMBDA_RUNTIME_DEPRECATION

    lam = _FakeLambda([{"FunctionName": "legacy", "Runtime": "nodejs20.x"}])
    findings = scan_lambda_runtimes(
        "us-east-1", lam, now=date(2026, 9, 11), table=LAMBDA_RUNTIME_DEPRECATION
    )
    assert len(findings) == 1
    assert findings[0].metadata["days_until"] < 0
    assert findings[0].severity == "critical"


def test_a_runtime_inside_the_window_is_flagged_but_not_critical():
    """python3.10 deprecates 2026-10-31, about 50 days after the reference date, so it lands
    in the forced 31-to-90-day band rather than the imminent one."""
    from sunset_scanner.eol_tables import LAMBDA_RUNTIME_DEPRECATION

    lam = _FakeLambda([{"FunctionName": "svc", "Runtime": "python3.10"}])
    findings = scan_lambda_runtimes(
        "us-east-1", lam, now=date(2026, 9, 11), table=LAMBDA_RUNTIME_DEPRECATION
    )
    assert len(findings) == 1 and findings[0].severity == "high"


def test_a_current_runtime_is_still_silent_against_the_real_table():
    from sunset_scanner.eol_tables import LAMBDA_RUNTIME_DEPRECATION

    lam = _FakeLambda([{"FunctionName": "svc", "Runtime": "python3.13"}])
    assert (
        scan_lambda_runtimes(
            "us-east-1", lam, now=date(2026, 9, 11), table=LAMBDA_RUNTIME_DEPRECATION
        )
        == []
    )
