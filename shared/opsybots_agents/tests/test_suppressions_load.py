# SPDX-License-Identifier: Apache-2.0
"""Tests for suppressions.load(), which had no coverage before #200.

The `apply`/`build_notice_finding` tests live in agents/cost-watchdog/tests/test_suppressions.py
for historical reasons. These cover the S3 read path, which is shared-lib behavior and belongs
next to the code.
"""

import pytest
from botocore.exceptions import ClientError

from opsybots_agents import suppressions


class _RaisingS3:
    def __init__(self, code: str):
        self.code = code

    def get_object(self, **_kwargs):
        raise ClientError({"Error": {"Code": self.code, "Message": "x"}}, "GetObject")


def test_load_returns_empty_for_a_genuinely_missing_file():
    for code in ("NoSuchKey", "404"):
        assert suppressions.load("b", "a", s3=_RaisingS3(code)).suppressions == []


def test_load_raises_on_access_denied_instead_of_pretending_the_file_is_empty():
    # A 403 used to be swallowed as "no suppressions", making a real permissions problem
    # indistinguishable from an absent file (#200). Every runner wraps this call, so the
    # raise degrades to a named "suppressions" error and a partial run rather than a crash.
    with pytest.raises(ClientError):
        suppressions.load("b", "a", s3=_RaisingS3("AccessDenied"))


def test_load_still_reraises_other_client_errors():
    with pytest.raises(ClientError):
        suppressions.load("b", "a", s3=_RaisingS3("InternalError"))


# ---------------------------------------------------------------------------
# The ack metadata contract (#501).
#
# `apply`'s whole-match ack branch coerces the stored severity to "info" and records the real one
# under metadata.suppression.original_severity. A DOWNSTREAM CONSUMER depends on that key: the
# best-practice checklist decides whether a finding is actionable on the EFFECTIVE severity,
# because reading the coerced "info" would treat every ack-suppressed finding as informational.
# (Deliberately not naming that module's path: this file ships in the public export and the
# consumer does not, and a shipped file referencing a pruned path fails the export gate.)
#
# The failure that makes this worth pinning is silent and green. Drop or rename the key and the
# fallback reads "info", the finding is filtered out as non-actionable, and a practice row whose
# suppression was DELETED stays "Accepted" instead of returning to "Gap". A false green, with
# nothing raising.
#
# There is an assertion on this in agents/cost-watchdog/tests/test_suppressions.py, which is where
# the apply/build_notice_finding tests live for historical reasons. These live beside the code, and
# spell out the consumer, so a refactor of the shared lib cannot lose the contract by touching only
# the shared lib's own suite.
# ---------------------------------------------------------------------------

from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource  # noqa: E402
from opsybots_agents.suppressions import Suppression, SuppressionFile, apply  # noqa: E402

ACTIONABLE_SEVERITIES = ("critical", "high", "medium", "low")


def _finding(fid: str = "f-1", severity: str = "high") -> Finding:
    return Finding(
        finding_id=fid,
        severity=severity,
        title=f"Title {fid}",
        description="...",
        resource=Resource(type="aws:test:thing", ids=["a"], region="us-east-1"),
        evidence=Evidence(query="q"),
        recommendation=Recommendation(
            summary="r",
            estimated_impact_usd_monthly=None,
            confidence="high",
            action_type="manual_review",
        ),
        tags=[],
    )


def _ack(fid: str) -> SuppressionFile:
    return SuppressionFile(
        suppressions=[
            Suppression(
                finding_id=fid, mode="ack", reason="hold", added_by="me", added_at="2026-05-02"
            )
        ]
    )


@pytest.mark.parametrize("severity", ACTIONABLE_SEVERITIES)
def test_ack_records_the_pre_suppression_severity_for_every_actionable_severity(severity):
    final, _, _, _ = apply([_finding(severity=severity)], _ack("f-1"))
    assert len(final) == 1
    assert final[0].severity == "info", "ack coerces the stored severity"
    meta = final[0].metadata or {}
    assert meta.get("suppressed") is True
    assert meta["suppression"]["original_severity"] == severity, (
        "the dashboard's practice overlay reads this key to recover the real severity; "
        "without it an ack-suppressed finding reads as info and a deleted suppression "
        "leaves the practice row falsely green"
    )


def test_ack_metadata_key_names_are_exactly_what_the_dashboard_reads():
    # Names, not just presence: a rename is the failure mode, and it is invisible to a test that
    # only checks the value is right somewhere in the document.
    final, _, _, _ = apply([_finding()], _ack("f-1"))
    meta = final[0].metadata or {}
    assert "suppressed" in meta
    assert "suppression" in meta
    assert "original_severity" in meta["suppression"]


def test_a_partial_suppression_does_not_write_original_severity():
    # partial leaves severity alone, so there is nothing to recover and the overlay's fallback to
    # the stored severity is the correct read. Pinned so "always write it" is not a tempting
    # simplification.
    doc = SuppressionFile(
        suppressions=[
            Suppression(
                finding_id="f-1",
                resource_ids=["a"],
                reason="one of them",
                added_by="me",
                added_at="2026-05-02",
            )
        ]
    )
    f = _finding()
    f.resource.ids = ["a", "b"]
    final, _, _, _ = apply([f], doc)
    assert final[0].severity == "high"
    assert "original_severity" not in (final[0].metadata or {}).get("suppression", {})


# ---------------------------------------------------------------------------
# What a partial acceptance and a "drop" leave behind.
#
# The same downstream consumer reads two more names, for a finding whose acceptance changed or ended
# after the scan. Both failures are silent: nothing raises, and the answer only says less.
#
# `removed_resource_ids` is the only record of the resources `apply` took off a finding. Rename it
# and the consumer sees only the ones that were left, so once the acceptance covers those instead, a
# finding with open resources reads as wholly accepted and is hidden.
#
# The notice's `applied` list is the only record of a finding that a "drop" left out. Rename it, or
# the `finding_id` or `mode` inside it, and an answer stops saying that a finding was left out, so a
# missing critical reads as none.
#
# agents/cost-watchdog/tests/test_suppressions.py asserts `partially_suppressed` and the notice's ID.
# They are asserted here as well, for the reason given above: these live beside the code.
# ---------------------------------------------------------------------------


def test_partial_metadata_key_names_are_exactly_what_the_dashboard_reads():
    doc = SuppressionFile(
        suppressions=[
            Suppression(
                finding_id="f-1",
                # "z" is accepted but was not found, so it was not taken off.
                resource_ids=["a", "b", "z"],
                reason="two of them",
                added_by="me",
                added_at="2026-05-02",
            )
        ]
    )
    f = _finding()
    f.resource.ids = ["a", "b", "c"]
    final, _, _, _ = apply([f], doc)
    assert final[0].resource.ids == ["c"]
    meta = final[0].metadata or {}
    assert "partially_suppressed" in meta
    assert meta["partially_suppressed"] is True
    assert "suppression" in meta
    assert "removed_resource_ids" in meta["suppression"], (
        "without this key a finding with open resources can read as wholly accepted"
    )
    assert meta["suppression"]["removed_resource_ids"] == ["a", "b"]


def test_the_saving_keys_are_exactly_what_the_dashboard_reads():
    # Under any other name the dashboard divides the saving evenly, or starts from what is left of it.
    assert suppressions.SAVINGS_BY_ID_KEY == "savings_by_id"
    f = _finding()
    f.resource.ids = ["a", "b"]
    f.recommendation.estimated_impact_usd_monthly = -10.0
    entry = Suppression(
        finding_id="f-1", resource_ids=["a"], reason="r", added_by="me", added_at="2026-05-02"
    )
    (out,) = apply([f], SuppressionFile(suppressions=[entry]), rescale_impact=True)[0]
    assert out.metadata["suppression"]["original_impact_usd_monthly"] == -10.0


def test_notice_records_a_dropped_finding_under_the_names_the_dashboard_reads():
    doc = SuppressionFile(
        suppressions=[
            Suppression(
                finding_id="f-1", mode="drop", reason="noise", added_by="me", added_at="2026-05-02"
            )
        ]
    )
    final, applied, expired, partials = apply([_finding("f-1"), _finding("f-2")], doc)
    assert [f.finding_id for f in final] == ["f-2"], "a drop leaves the finding out entirely"

    notice = suppressions.build_notice_finding("some-agent", "b", applied, expired, partials)
    assert notice is not None
    assert notice.finding_id == "some-agent-suppressions-active"
    assert "applied" in notice.evidence.raw, (
        "without this key nothing says that a finding was left out of the results"
    )
    (entry,) = notice.evidence.raw["applied"]
    assert "finding_id" in entry
    assert "mode" in entry
    assert entry["finding_id"] == "f-1"
    assert entry["mode"] == "drop"
