# SPDX-License-Identifier: Apache-2.0
from datetime import date, timedelta

from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource
from opsybots_agents.suppressions import Suppression, SuppressionFile, apply, build_notice_finding

AGENT_ID = "cost-watchdog"
BUCKET = "opsybots-agent-findings"


def _f(
    fid: str, severity: str = "high", impact: float = -100.0, ids: list[str] | None = None
) -> Finding:
    return Finding(
        finding_id=fid,
        severity=severity,
        title=f"Title {fid}",
        description="...",
        resource=Resource(
            type="aws:test:thing", ids=ids or ["a", "b", "c", "d"], region="us-east-1"
        ),
        evidence=Evidence(query="q"),
        recommendation=Recommendation(
            summary="r",
            estimated_impact_usd_monthly=impact,
            confidence="high",
            action_type="manual_review",
        ),
        tags=[],
    )


def test_no_suppressions_passes_through():
    findings = [_f("cw-a"), _f("cw-b")]
    final, applied, expired, partials = apply(findings, SuppressionFile(), rescale_impact=True)
    assert [f.finding_id for f in final] == ["cw-a", "cw-b"]
    assert applied == [] and expired == [] and partials == []


def test_whole_finding_ack_keeps_at_info_with_metadata():
    findings = [_f("cw-a", severity="high")]
    doc = SuppressionFile(
        suppressions=[
            Suppression(
                finding_id="cw-a", mode="ack", reason="hold", added_by="me", added_at="2026-05-02"
            ),
        ]
    )
    final, applied, _, _ = apply(findings, doc, rescale_impact=True)
    assert len(final) == 1
    assert final[0].severity == "info"
    assert final[0].metadata is not None
    assert final[0].metadata["suppressed"] is True
    assert final[0].metadata["suppression"]["original_severity"] == "high"
    assert applied[0].finding_id == "cw-a"


def test_whole_finding_drop_removes_from_list():
    findings = [_f("cw-a"), _f("cw-b")]
    doc = SuppressionFile(
        suppressions=[
            Suppression(
                finding_id="cw-a",
                mode="drop",
                reason="false positive",
                added_by="me",
                added_at="2026-05-02",
            ),
        ]
    )
    final, applied, _, _ = apply(findings, doc, rescale_impact=True)
    assert [f.finding_id for f in final] == ["cw-b"]
    assert len(applied) == 1


def test_partial_suppression_recomputes_impact_linearly():
    findings = [_f("cw-elb", impact=-100.0, ids=["a", "b", "c", "d"])]
    doc = SuppressionFile(
        suppressions=[
            Suppression(
                finding_id="cw-elb",
                resource_ids=["a", "b"],
                reason="pentest LBs",
                added_by="me",
                added_at="2026-05-02",
            ),
        ]
    )
    final, applied, _, partials = apply(findings, doc, rescale_impact=True)
    assert len(final) == 1
    assert final[0].resource.ids == ["c", "d"]
    assert final[0].recommendation.estimated_impact_usd_monthly == -50.0
    assert final[0].recommendation.confidence == "low"
    assert final[0].metadata["partially_suppressed"] is True
    assert partials[0]["removed_count"] == 2 and partials[0]["remaining_count"] == 2


def test_partial_suppression_filtering_all_resources_degrades_to_whole_ack():
    findings = [_f("cw-elb", impact=-100.0, ids=["a", "b"])]
    doc = SuppressionFile(
        suppressions=[
            Suppression(
                finding_id="cw-elb",
                resource_ids=["a", "b"],
                reason="all of them",
                added_by="me",
                added_at="2026-05-02",
            ),
        ]
    )
    final, _, _, _ = apply(findings, doc, rescale_impact=True)
    assert len(final) == 1
    assert final[0].severity == "info"
    assert final[0].metadata["suppressed"] is True


def test_expired_suppression_does_not_filter():
    findings = [_f("cw-a", severity="high")]
    yesterday = (date.today() - timedelta(days=1)).isoformat()
    doc = SuppressionFile(
        suppressions=[
            Suppression(
                finding_id="cw-a",
                mode="ack",
                reason="old",
                added_by="me",
                added_at="2026-01-01",
                expires_at=yesterday,
            ),
        ]
    )
    final, applied, expired, _ = apply(findings, doc, rescale_impact=True)
    assert final[0].severity == "high"
    assert applied == []
    assert len(expired) == 1


def test_notice_finding_emitted_when_anything_active_or_expired():
    yesterday = (date.today() - timedelta(days=1)).isoformat()
    applied = [
        Suppression(finding_id="cw-a", mode="ack", reason="r", added_by="me", added_at="2026-05-02")
    ]
    expired = [
        Suppression(
            finding_id="cw-z",
            mode="ack",
            reason="r",
            added_by="me",
            added_at="2026-01-01",
            expires_at=yesterday,
        )
    ]
    notice = build_notice_finding(AGENT_ID, BUCKET, applied, expired, [])
    assert notice is not None
    assert notice.severity == "info"
    assert notice.finding_id == f"{AGENT_ID}-suppressions-active"


def test_notice_finding_none_when_nothing_to_report():
    assert build_notice_finding(AGENT_ID, BUCKET, [], [], []) is None


def test_partial_suppression_preserves_the_scanner_total():
    # total_count means how many the scanner FOUND, independent of truncation and of
    # suppression. Partial suppression rebuilds the resource via model_copy, which does not
    # re-run validation, so the recorded total must survive filtering (#226).
    from opsybots_agents.schema import Resource

    finding = _f("cw-x", ids=["a", "b", "c", "d"])
    finding = finding.model_copy(
        update={
            "resource": Resource.capped(type="aws:test:thing", ids=[f"r{i}" for i in range(214)])
        }
    )
    assert finding.resource.total_count == 214

    sup = SuppressionFile(
        suppressions=[
            Suppression(
                finding_id="cw-x",
                resource_ids=["r0", "r1"],
                reason="known",
                added_by="t",
                added_at="2026-07-27",
            )
        ]
    )
    out, _applied, _expired, _summaries = apply([finding], sup)

    assert len(out) == 1
    assert out[0].resource.total_count == 214
    assert "r0" not in out[0].resource.ids
    assert len(out[0].resource.ids) == 198  # 200 carried, 2 filtered
