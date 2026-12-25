# SPDX-License-Identifier: Apache-2.0
import pytest
from botocore.exceptions import ClientError

from commitment_scanner.scanners.utilization import (
    scan_rds_ri_utilization,
    scan_savings_plans_utilization,
)


class _StubCE:
    def __init__(self, sp_total=None, rds_total=None):
        self._sp = sp_total
        self._rds = rds_total

    def get_savings_plans_utilization(self, **kw):
        return {"Total": {"Utilization": self._sp}} if self._sp else {"Total": {"Utilization": {}}}

    def get_reservation_utilization(self, **kw):
        return {"Total": self._rds or {}}


def test_sp_utilization_emits_below_threshold():
    ce = _StubCE(
        sp_total={
            "TotalCommitment": "1000.0",
            "UtilizationPercentage": "80.0",
            "UnusedCommitment": "200.0",
        }
    )
    findings = scan_savings_plans_utilization(ce)
    assert [f.finding_id for f in findings] == ["commitment-utilization-savings-plans"]
    assert findings[0].severity == "high"  # 200/mo unused
    assert findings[0].recommendation.estimated_impact_usd_monthly == 200.0


def test_sp_utilization_silent_when_fully_used_or_no_commitment():
    fully = _StubCE(
        sp_total={
            "TotalCommitment": "1000.0",
            "UtilizationPercentage": "99.0",
            "UnusedCommitment": "0.0",
        }
    )
    none = _StubCE(
        sp_total={"TotalCommitment": "0", "UtilizationPercentage": "0", "UnusedCommitment": "0"}
    )
    assert scan_savings_plans_utilization(fully) == []
    assert scan_savings_plans_utilization(none) == []


def test_rds_ri_utilization_emits_below_threshold():
    ce = _StubCE(rds_total={"UtilizationPercentage": "70.0", "UnrealizedSavings": "45.0"})
    findings = scan_rds_ri_utilization(ce)
    assert [f.finding_id for f in findings] == ["commitment-utilization-rds-ri"]
    assert findings[0].severity == "medium"  # 45/mo


def test_rds_ri_utilization_silent_when_no_reservations():
    assert scan_rds_ri_utilization(_StubCE(rds_total={})) == []


def _client_error(code, op):
    return ClientError({"Error": {"Code": code, "Message": "x"}}, op)


class _RaisingCE:
    def __init__(self, code):
        self._code = code

    def get_savings_plans_utilization(self, **kw):
        raise _client_error(self._code, "GetSavingsPlansUtilization")

    def get_reservation_utilization(self, **kw):
        raise _client_error(self._code, "GetReservationUtilization")


def test_utilization_empty_on_data_unavailable():
    # Cost Explorer raises DataUnavailableException when the account has no SP/RI at all.
    ce = _RaisingCE("DataUnavailableException")
    assert scan_savings_plans_utilization(ce) == []
    assert scan_rds_ri_utilization(ce) == []


def test_utilization_reraises_other_client_errors():
    # A real error (e.g. AccessDenied) must surface as a scanner error, not be masked as no-data.
    ce = _RaisingCE("AccessDeniedException")
    with pytest.raises(ClientError):
        scan_savings_plans_utilization(ce)
    with pytest.raises(ClientError):
        scan_rds_ri_utilization(ce)
