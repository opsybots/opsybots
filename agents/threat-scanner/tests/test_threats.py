# SPDX-License-Identifier: Apache-2.0
import pytest
from botocore.exceptions import ClientError

from opsybots_agents.refusals import capture_refusals
from opsybots_agents.severity import SEVERITY_CEILING_KEY
from threat_scanner.scanners.threats import scan_guardduty_threats


class _FakeGD:
    def __init__(
        self,
        detectors=None,
        finding_ids=None,
        findings=None,
        raise_on=None,
        finding_count=None,
        detector_pages=None,
        raise_on_get_findings=False,
    ):
        self._detectors = detectors if detectors is not None else ["d-1"]
        # detector_pages: list of pages, each a list of detector ids. Defaults to one page
        # holding every detector.
        self._detector_pages = detector_pages if detector_pages is not None else [self._detectors]
        if finding_count is not None:
            # Synthesize finding_count low-severity findings so the truncation path can be
            # exercised without hand-listing hundreds of ids; low severity keeps them all in
            # the minor roll-up rather than exploding into per-type major findings.
            finding_ids = [f"synth-{i}" for i in range(finding_count)]
            findings = [
                _gd_finding(f"synth-{i}", "Recon:EC2/Portscan", 2.0, instance=f"i-synth-{i}")
                for i in range(finding_count)
            ]
        self._finding_ids = finding_ids or []
        self._findings = findings or []
        self._raise_on = raise_on or set()
        self._raise_on_get_findings = raise_on_get_findings

    def get_paginator(self, name):
        if name == "list_detectors":
            if "list_detectors" in self._raise_on:
                return _RaisingPaginator()
            return _FakePaginator([{"DetectorIds": p} for p in self._detector_pages])
        assert name == "list_findings"
        ids = self._finding_ids
        return _FakePaginator([{"FindingIds": ids}])

    def get_findings(self, DetectorId, FindingIds):
        if self._raise_on_get_findings:
            raise ClientError({"Error": {"Code": "InternalServerErrorException"}}, "GetFindings")
        return {"Findings": [f for f in self._findings if f["Id"] in FindingIds]}


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _RaisingPaginator:
    """A paginator whose get_paginator() call succeeds but raises on iteration, matching real
    botocore behavior: the ClientError surfaces while consuming pages, not at construction."""

    def paginate(self, **kwargs):
        def _gen():
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException", "Message": "denied"}}, "ListDetectors"
            )
            yield  # pragma: no cover

        return _gen()


def _gd_finding(fid, ftype, score, instance="i-1"):
    return {
        "Id": fid,
        "Type": ftype,
        "Severity": score,
        "Description": f"desc for {ftype}",
        "Resource": {"ResourceType": "Instance", "InstanceDetails": {"InstanceId": instance}},
    }


def test_no_detector_is_silent():
    # security-scanner owns "GuardDuty not enabled"; we emit nothing.
    assert scan_guardduty_threats("us-east-1", _FakeGD(detectors=[])) == []


def test_high_finding_becomes_its_own_actionable_finding():
    gd = _FakeGD(
        finding_ids=["a"],
        findings=[_gd_finding("a", "UnauthorizedAccess:EC2/SSHBruteForce", 8.0)],
    )
    out = scan_guardduty_threats("us-east-1", gd)
    assert len(out) == 1
    assert out[0].severity == "high"
    assert out[0].resource.ids == ["Instance:i-1"]
    assert out[0].finding_id.startswith("threat-gd-")


def test_individual_threat_findings_carry_their_native_severity_as_a_ceiling():
    """Same passthrough rule as the controls lens beside it: GuardDuty already graded this, so
    the review may lower it but never raise it above what the detector said.

    Both bands are present on purpose: a single `high` fixture cannot tell the stamped value from
    a hardcoded `"high"`, and since the ceiling is enforced last in `clamp_severity`, that mistake
    would drag a critical detection down to high rather than letting anything through.
    """
    gd = _FakeGD(
        finding_ids=["a", "b"],
        findings=[
            _gd_finding("a", "UnauthorizedAccess:EC2/SSHBruteForce", 8.0),
            _gd_finding("b", "Backdoor:EC2/C&CActivity.B", 9.0),
        ],
    )
    out = scan_guardduty_threats("us-east-1", gd)
    individual = [
        f for f in out if f.finding_id.startswith("threat-gd-") and "minor" not in f.finding_id
    ]
    assert {f.severity for f in individual} == {"high", "critical"}, (
        "fixture must span more than one band, or the assertion below cannot tell the stamped "
        "value from a literal"
    )
    for f in individual:
        assert (f.metadata or {})[SEVERITY_CEILING_KEY] == f.severity


def test_duplicate_type_and_resource_aggregate_with_count():
    gd = _FakeGD(
        finding_ids=["a", "b"],
        findings=[
            _gd_finding("a", "Recon:EC2/Portscan", 8.0),
            _gd_finding("b", "Recon:EC2/Portscan", 8.5),
        ],
    )
    out = scan_guardduty_threats("us-east-1", gd)
    assert len(out) == 1
    assert out[0].evidence.raw["occurrences"] == 2


def test_medium_low_roll_up_into_one_summary():
    gd = _FakeGD(
        finding_ids=["a", "b"],
        findings=[
            _gd_finding("a", "Recon:EC2/Portscan", 5.0),
            _gd_finding("b", "Behavior:EC2/NetworkPortUnusual", 2.0),
        ],
    )
    out = scan_guardduty_threats("us-east-1", gd)
    assert len(out) == 1
    assert out[0].finding_id == "threat-gd-minor-us-east-1"
    assert out[0].severity == "medium"
    assert out[0].evidence.raw["total"] == 2


def test_the_roll_up_and_coverage_findings_get_no_ceiling():
    """They are already SEVERITY_PINNED_TAGS, which bypasses every rule including this one, so a
    ceiling on them would be inert and would imply a bound that is not doing the work."""
    out = scan_guardduty_threats("us-east-1", _FakeGD(finding_count=620))
    pinned = [f for f in out if {"summary", "coverage"} & set(f.tags)]
    assert {f.finding_id for f in pinned} == {
        "threat-gd-minor-us-east-1",
        "threat-gd-truncated-us-east-1",
    }, "fixtures must reach every pinned finding this lens emits"
    for f in pinned:
        assert SEVERITY_CEILING_KEY not in (f.metadata or {})


def test_a_refused_list_detectors_is_recorded_not_passed():
    gd = _FakeGD(raise_on={"list_detectors"})
    with capture_refusals() as rec:
        assert scan_guardduty_threats("us-east-1", gd) == []
    assert rec == {"guardduty:ListDetectors": 1}


def test_a_refused_list_findings_is_recorded_not_passed():
    class _DeniedListFindings(_FakeGD):
        def get_paginator(self, name):
            if name == "list_findings":
                return _RaisingPaginator()
            return super().get_paginator(name)

    with capture_refusals() as rec:
        assert scan_guardduty_threats("us-east-1", _DeniedListFindings()) == []
    assert rec == {"guardduty:ListFindings": 1}


@pytest.mark.parametrize("name", ["list_detectors", "list_findings"])
def test_throttling_on_a_guardduty_list_raises(name):
    class _Throttled:
        def paginate(self, **kwargs):
            raise ClientError({"Error": {"Code": "ThrottlingException"}}, "ListX")

    class _GD(_FakeGD):
        def get_paginator(self, n):
            if n == name:
                return _Throttled()
            return super().get_paginator(n)

    with capture_refusals() as rec, pytest.raises(ClientError):
        scan_guardduty_threats("us-east-1", _GD(finding_ids=["a"]))
    assert rec == {}


def test_distinct_eks_clusters_do_not_aggregate():
    def _eks_finding(fid, cluster_name):
        return {
            "Id": fid,
            "Type": "CryptoCurrency:EKS/BitcoinTool.B",
            "Severity": 8.0,
            "Description": f"desc for {cluster_name}",
            "Resource": {
                "ResourceType": "EKSCluster",
                "EksClusterDetails": {"Name": cluster_name},
            },
        }

    gd = _FakeGD(
        finding_ids=["a", "b"],
        findings=[
            _eks_finding("a", "cluster-a"),
            _eks_finding("b", "cluster-b"),
        ],
    )
    out = scan_guardduty_threats("us-east-1", gd)
    assert len(out) == 2
    ids = [f.finding_id for f in out]
    assert len(set(ids)) == 2


def test_no_truncation_notice_below_the_cap():
    out = scan_guardduty_threats("us-east-1", _FakeGD(finding_count=3))
    assert not [f for f in out if "truncated" in f.tags]


def test_truncation_notice_reports_the_true_total():
    out = scan_guardduty_threats("us-east-1", _FakeGD(finding_count=620))
    notice = [f for f in out if "truncated" in f.tags]
    assert len(notice) == 1
    assert notice[0].finding_id == "threat-gd-truncated-us-east-1"
    assert notice[0].evidence.raw["read"] == 500
    assert notice[0].evidence.raw["total"] == 620


def test_no_notice_when_total_is_exactly_the_cap():
    # Boundary check for the same false-truncation shape found in controls.py: threats.py
    # captures total_active before truncating, so this should already hold, verified by test
    # rather than argument.
    out = scan_guardduty_threats("us-east-1", _FakeGD(finding_count=500))
    assert not [f for f in out if "truncated" in f.tags]


def test_detector_on_second_page_is_used():
    # AWS allows exactly one GuardDuty detector per region in practice, so this cannot exercise
    # a realistic multi-detector scenario; it proves the list_detectors paginator is consumed
    # rather than only its first page.
    gd = _FakeGD(
        detector_pages=[[], ["d-2"]],
        finding_ids=["a"],
        findings=[_gd_finding("a", "UnauthorizedAccess:EC2/SSHBruteForce", 8.0)],
    )
    out = scan_guardduty_threats("us-east-1", gd)
    assert len(out) == 1
    assert out[0].severity == "high"
    assert out[0].resource.ids == ["Instance:i-1"]


def test_a_failed_get_findings_batch_propagates_instead_of_vanishing():
    """A swallowed batch dropped up to 50 GuardDuty findings with no counter and no
    disclosure, and because total_active is captured before the loop, an account under the 500
    cap fired no truncation notice either, so the loss was invisible. The codebase's recorded
    preference after #290 is to let it raise: the region degrades to partial with
    guardduty_threats named, rather than reporting success with a silently short list."""
    import pytest

    gd = _FakeGD(
        finding_ids=["a"],
        findings=[_gd_finding("a", "UnauthorizedAccess:EC2/SSHBruteForce", 8.0)],
        raise_on_get_findings=True,
    )
    with pytest.raises(ClientError):
        scan_guardduty_threats("us-east-1", gd)
