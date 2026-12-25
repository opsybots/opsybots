# SPDX-License-Identifier: Apache-2.0
def test_identity_constants():
    import sunset_scanner

    assert sunset_scanner.AGENT_ID == "sunset-scanner"
    assert sunset_scanner.__version__ == "0.3.0"
    assert sunset_scanner.SCHEMA_VERSION == "1.0"


def test_common_helpers_importable():
    from sunset_scanner.scanners import _candidate, signals_for

    sig = signals_for(["prod-api"])
    assert sig == {"prod_signal": True, "compliance_signal": False}
    f = _candidate(
        finding_id="sun-x",
        severity_str="low",
        title="t",
        description="d",
        resource_type="aws:lambda:function",
        resource_ids=["fn"],
        region="us-east-1",
        evidence_query="q",
        evidence_raw=[],
        rec_summary="do it",
    )
    assert f.recommendation.estimated_impact_usd_monthly is None
