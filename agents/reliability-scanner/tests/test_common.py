# SPDX-License-Identifier: Apache-2.0
from reliability_scanner.scanners._common import looks_prod, looks_regulated, signals_for


def test_looks_prod_by_name():
    assert looks_prod("prod-orders-db", None) is True
    assert looks_prod("dev-scratch", None) is False


def test_looks_prod_by_tag():
    assert looks_prod("db1", [{"Key": "Environment", "Value": "Production"}]) is True
    assert looks_prod("db1", [{"Key": "Environment", "Value": "staging"}]) is False


def test_looks_regulated_by_name_and_tag():
    assert looks_regulated("phi-archive", None) is True
    assert looks_regulated("bucket", [{"Key": "Compliance", "Value": "HIPAA"}]) is True
    assert looks_regulated("bucket", [{"Key": "team", "Value": "web"}]) is False


def test_signals_for_any_prod_or_regulated():
    assert signals_for(["dev-a", "prod-b"]) == {"prod_signal": True, "compliance_signal": False}
    assert signals_for(["dev-a", "hipaa-b"]) == {"prod_signal": False, "compliance_signal": True}
    assert signals_for(["dev-a", "dev-b"]) == {"prod_signal": False, "compliance_signal": False}
