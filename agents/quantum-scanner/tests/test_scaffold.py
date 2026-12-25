# SPDX-License-Identifier: Apache-2.0
def test_identity_constants():
    import quantum_scanner

    assert quantum_scanner.AGENT_ID == "quantum-scanner"
    assert quantum_scanner.__version__ == "0.1.0"
    assert quantum_scanner.SCHEMA_VERSION == "1.0"


def test_common_helpers_importable():
    from quantum_scanner.scanners import _candidate, is_public_scheme

    assert is_public_scheme("internet-facing") is True
    assert is_public_scheme("internal") is False
    assert is_public_scheme(None) is False
    f = _candidate(
        finding_id="qs-x",
        severity_str="low",
        title="t",
        description="d",
        resource_type="aws:elbv2:loadbalancer",
        resource_ids=["lb"],
        region="us-east-1",
        evidence_query="q",
        evidence_raw=[],
        rec_summary="do it",
    )
    assert f.recommendation.estimated_impact_usd_monthly is None
    assert f.resource.total_count == 1
