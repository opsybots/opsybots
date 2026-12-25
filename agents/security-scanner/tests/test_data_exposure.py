# SPDX-License-Identifier: Apache-2.0
import pytest
from botocore.exceptions import ClientError
from opsybots_agents.refusals import capture_refusals

_ERR = ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, "Op")
_THROTTLE = ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow"}}, "Op")


def _denied(op):
    return ClientError({"Error": {"Code": "AccessDenied", "Message": "x"}}, op)


def _throttled(op):
    return ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, op)


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages
        self.paginate_kwargs = None  # captured so tests can assert exact filter kwargs

    def paginate(self, **kwargs):
        self.paginate_kwargs = kwargs
        return iter(self._pages)


class _RaisingPaginator:
    def paginate(self, **kwargs):
        raise _ERR


class _FakeEC2Snapshots:
    def __init__(self, pages):
        self.paginator = _FakePaginator(pages)  # exposed for kwarg assertions

    def get_paginator(self, name):
        assert name == "describe_snapshots"
        return self.paginator


def test_public_ebs_snapshot_is_critical():
    from security_scanner.scanners import scan_public_ebs_snapshots

    ec2 = _FakeEC2Snapshots([{"Snapshots": [{"SnapshotId": "snap-1", "VolumeId": "vol-1"}]}])
    findings = scan_public_ebs_snapshots("us-east-1", ec2)
    assert len(findings) == 1
    assert findings[0].severity == "critical"
    assert findings[0].resource.ids == ["snap-1"]
    # The security-critical filter: only self-owned snapshots restorable by "all".
    assert ec2.paginator.paginate_kwargs == {"OwnerIds": ["self"], "RestorableByUserIds": ["all"]}


def test_no_public_ebs_snapshots_is_empty():
    from security_scanner.scanners import scan_public_ebs_snapshots

    ec2 = _FakeEC2Snapshots([{"Snapshots": []}])
    assert scan_public_ebs_snapshots("us-east-1", ec2) == []


def test_ebs_snapshots_refused_records_the_action_and_reports_nothing():
    from security_scanner.scanners import scan_public_ebs_snapshots

    class _Raises:
        def get_paginator(self, name):
            return _RaisingPaginator()

    with capture_refusals() as rec:
        assert scan_public_ebs_snapshots("us-east-1", _Raises()) == []
    assert rec == {"ec2:DescribeSnapshots": 1}


def test_ebs_snapshots_throttling_raises():
    from security_scanner.scanners import scan_public_ebs_snapshots

    class _Throttles:
        def get_paginator(self, name):
            class _P:
                def paginate(self, **kwargs):
                    raise _THROTTLE

            return _P()

    with capture_refusals():
        with pytest.raises(ClientError):
            scan_public_ebs_snapshots("us-east-1", _Throttles())


class _FakeRDS:
    def __init__(self, pages, attrs, cluster_pages=None, cluster_attrs=None):
        self._pages = pages
        self._attrs = attrs  # dict: snapshot_id -> restore attribute values
        self._cluster_pages = (
            cluster_pages if cluster_pages is not None else [{"DBClusterSnapshots": []}]
        )
        self._cluster_attrs = (
            cluster_attrs or {}
        )  # dict: cluster_snapshot_id -> restore attribute values
        self.paginators = {}  # name -> _FakePaginator, exposed for kwarg assertions

    def get_paginator(self, name):
        if name == "describe_db_snapshots":
            p = _FakePaginator(self._pages)
        elif name == "describe_db_cluster_snapshots":
            p = _FakePaginator(self._cluster_pages)
        else:
            raise AssertionError(f"unexpected paginator {name}")
        self.paginators[name] = p
        return p

    def describe_db_snapshot_attributes(self, DBSnapshotIdentifier):
        return {
            "DBSnapshotAttributesResult": {
                "DBSnapshotAttributes": [
                    {
                        "AttributeName": "restore",
                        "AttributeValues": self._attrs.get(DBSnapshotIdentifier, []),
                    }
                ]
            }
        }

    def describe_db_cluster_snapshot_attributes(self, DBClusterSnapshotIdentifier):
        return {
            "DBClusterSnapshotAttributesResult": {
                "DBClusterSnapshotAttributes": [
                    {
                        "AttributeName": "restore",
                        "AttributeValues": self._cluster_attrs.get(DBClusterSnapshotIdentifier, []),
                    }
                ]
            }
        }


def test_public_rds_snapshot_is_critical():
    from security_scanner.scanners import scan_public_rds_snapshots

    rds = _FakeRDS(
        pages=[
            {"DBSnapshots": [{"DBSnapshotIdentifier": "snap-a", "DBInstanceIdentifier": "db-a"}]}
        ],
        attrs={"snap-a": ["all"]},
    )
    findings = scan_public_rds_snapshots("us-east-1", rds)
    assert len(findings) == 1 and findings[0].severity == "critical"
    assert findings[0].resource.ids == ["snap-a"]
    # Only manual snapshots are inspected (automated ones can't be shared).
    assert rds.paginators["describe_db_snapshots"].paginate_kwargs == {"SnapshotType": "manual"}
    assert rds.paginators["describe_db_cluster_snapshots"].paginate_kwargs == {
        "SnapshotType": "manual"
    }


def test_rds_snapshot_shared_to_one_account_is_not_flagged():
    from security_scanner.scanners import scan_public_rds_snapshots

    rds = _FakeRDS(
        pages=[
            {"DBSnapshots": [{"DBSnapshotIdentifier": "snap-b", "DBInstanceIdentifier": "db-b"}]}
        ],
        attrs={"snap-b": ["123456789012"]},
    )
    assert scan_public_rds_snapshots("us-east-1", rds) == []


def test_public_aurora_cluster_snapshot_is_critical():
    from security_scanner.scanners import scan_public_rds_snapshots

    rds = _FakeRDS(
        pages=[{"DBSnapshots": []}],
        attrs={},
        cluster_pages=[
            {
                "DBClusterSnapshots": [
                    {
                        "DBClusterSnapshotIdentifier": "cluster-snap-a",
                        "DBClusterIdentifier": "cluster-a",
                    }
                ]
            }
        ],
        cluster_attrs={"cluster-snap-a": ["all"]},
    )
    findings = scan_public_rds_snapshots("us-east-1", rds)
    assert len(findings) == 1 and findings[0].severity == "critical"
    assert findings[0].resource.ids == ["cluster-snap-a"]


def test_cluster_snapshot_shared_to_one_account_is_not_flagged():
    from security_scanner.scanners import scan_public_rds_snapshots

    rds = _FakeRDS(
        pages=[{"DBSnapshots": []}],
        attrs={},
        cluster_pages=[
            {
                "DBClusterSnapshots": [
                    {
                        "DBClusterSnapshotIdentifier": "cluster-snap-b",
                        "DBClusterIdentifier": "cluster-b",
                    }
                ]
            }
        ],
        cluster_attrs={"cluster-snap-b": ["123456789012"]},
    )
    assert scan_public_rds_snapshots("us-east-1", rds) == []


def _rds_snap(sid):
    return {"DBSnapshotIdentifier": sid, "DBInstanceIdentifier": "db-" + sid}


def _cluster_snap(sid):
    return {"DBClusterSnapshotIdentifier": sid, "DBClusterIdentifier": "c-" + sid}


class _RDSRefusingAttributes(_FakeRDS):
    """Refuses the per-snapshot attribute read for the named snapshots."""

    def __init__(self, *args, refused=(), error=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._refused = set(refused)
        self._error = error or _denied("DescribeDBSnapshotAttributes")

    def describe_db_snapshot_attributes(self, DBSnapshotIdentifier):
        if DBSnapshotIdentifier in self._refused:
            raise self._error
        return super().describe_db_snapshot_attributes(DBSnapshotIdentifier)

    def describe_db_cluster_snapshot_attributes(self, DBClusterSnapshotIdentifier):
        if DBClusterSnapshotIdentifier in self._refused:
            raise self._error
        return super().describe_db_cluster_snapshot_attributes(DBClusterSnapshotIdentifier)


def test_rds_snapshot_lists_refused_record_both_actions():
    from security_scanner.scanners import scan_public_rds_snapshots

    class _Raises:
        def get_paginator(self, name):
            return _RaisingPaginator()

    with capture_refusals() as rec:
        assert scan_public_rds_snapshots("us-east-1", _Raises()) == []
    assert rec == {"rds:DescribeDBSnapshots": 1, "rds:DescribeDBClusterSnapshots": 1}


def test_rds_every_snapshot_attribute_read_refused_records_the_count():
    from security_scanner.scanners import scan_public_rds_snapshots

    rds = _RDSRefusingAttributes(
        pages=[{"DBSnapshots": [_rds_snap("a"), _rds_snap("b")]}],
        attrs={},
        cluster_pages=[{"DBClusterSnapshots": [_cluster_snap("c")]}],
        refused={"a", "b", "c"},
    )
    with capture_refusals() as rec:
        assert scan_public_rds_snapshots("us-east-1", rds) == []
    assert rec == {
        "rds:DescribeDBSnapshotAttributes": 2,
        "rds:DescribeDBClusterSnapshotAttributes": 1,
    }


def test_rds_one_refused_snapshot_beside_readable_ones_keeps_their_verdicts():
    from security_scanner.scanners import scan_public_rds_snapshots

    rds = _RDSRefusingAttributes(
        pages=[{"DBSnapshots": [_rds_snap("denied"), _rds_snap("open")]}],
        attrs={"open": ["all"]},
        cluster_pages=[
            {"DBClusterSnapshots": [_cluster_snap("denied-c"), _cluster_snap("open-c")]}
        ],
        cluster_attrs={"open-c": ["all"]},
        refused={"denied", "denied-c"},
    )
    with capture_refusals() as rec:
        findings = scan_public_rds_snapshots("us-east-1", rds)
    assert findings[0].resource.ids == ["open", "open-c"]
    assert rec == {
        "rds:DescribeDBSnapshotAttributes": 1,
        "rds:DescribeDBClusterSnapshotAttributes": 1,
    }


def test_rds_throttled_attribute_read_raises():
    from security_scanner.scanners import scan_public_rds_snapshots

    rds = _RDSRefusingAttributes(
        pages=[{"DBSnapshots": [_rds_snap("a")]}],
        attrs={},
        refused={"a"},
        error=_throttled("DescribeDBSnapshotAttributes"),
    )
    with capture_refusals():
        with pytest.raises(ClientError):
            scan_public_rds_snapshots("us-east-1", rds)


def test_rds_throttled_cluster_attribute_read_raises():
    from security_scanner.scanners import scan_public_rds_snapshots

    rds = _RDSRefusingAttributes(
        pages=[{"DBSnapshots": []}],
        attrs={},
        cluster_pages=[{"DBClusterSnapshots": [_cluster_snap("c")]}],
        refused={"c"},
        error=_throttled("DescribeDBClusterSnapshotAttributes"),
    )
    with capture_refusals():
        with pytest.raises(ClientError):
            scan_public_rds_snapshots("us-east-1", rds)


def test_rds_throttled_snapshot_lists_raise():
    from security_scanner.scanners import scan_public_rds_snapshots

    class _Throttles:
        def get_paginator(self, name):
            class _P:
                def paginate(self, **kwargs):
                    raise _THROTTLE

            return _P()

    with capture_refusals():
        with pytest.raises(ClientError):
            scan_public_rds_snapshots("us-east-1", _Throttles())


class _FakeEC2Images:
    def __init__(self, pages):
        self.paginator = _FakePaginator(pages)  # exposed for kwarg assertions

    def get_paginator(self, name):
        assert name == "describe_images"
        return self.paginator


def test_public_ami_is_high():
    from security_scanner.scanners import scan_public_amis

    ec2 = _FakeEC2Images([{"Images": [{"ImageId": "ami-1", "Name": "web", "Public": True}]}])
    findings = scan_public_amis("us-east-1", ec2)
    assert len(findings) == 1 and findings[0].severity == "high"
    assert findings[0].resource.ids == ["ami-1"]
    assert ec2.paginator.paginate_kwargs == {"Owners": ["self"]}


def test_private_ami_is_not_flagged():
    from security_scanner.scanners import scan_public_amis

    ec2 = _FakeEC2Images([{"Images": [{"ImageId": "ami-2", "Name": "web", "Public": False}]}])
    assert scan_public_amis("us-east-1", ec2) == []


def test_public_ami_on_second_page_is_found():
    from security_scanner.scanners import scan_public_amis

    # The public AMI sits on page two, so the finding only shows up if the scanner
    # accumulates every page rather than stopping after the first.
    ec2 = _FakeEC2Images(
        [
            {"Images": [{"ImageId": "ami-priv", "Name": "internal", "Public": False}]},
            {"Images": [{"ImageId": "ami-pub", "Name": "leaky", "Public": True}]},
        ]
    )
    findings = scan_public_amis("us-east-1", ec2)
    assert len(findings) == 1
    assert findings[0].resource.ids == ["ami-pub"]


def test_public_amis_refused_records_the_action_and_reports_nothing():
    from security_scanner.scanners import scan_public_amis

    class _Raises:
        def get_paginator(self, name):
            return _RaisingPaginator()

    with capture_refusals() as rec:
        assert scan_public_amis("us-east-1", _Raises()) == []
    assert rec == {"ec2:DescribeImages": 1}


def test_public_amis_throttling_raises():
    from security_scanner.scanners import scan_public_amis

    class _Throttles:
        def get_paginator(self, name):
            class _P:
                def paginate(self, **kwargs):
                    raise _THROTTLE

            return _P()

    with capture_refusals():
        with pytest.raises(ClientError):
            scan_public_amis("us-east-1", _Throttles())


class _FakeAA:
    def __init__(self, analyzers, findings, analyzer_pages=None):
        # analyzer_pages, when given, overrides the single-page wrapping of
        # analyzers so a test can put the ACTIVE analyzer past page one.
        self._analyzer_pages = (
            analyzer_pages if analyzer_pages is not None else [{"analyzers": analyzers}]
        )
        self._findings = findings

    def get_paginator(self, name):
        if name == "list_analyzers":
            return _FakePaginator(self._analyzer_pages)
        assert name == "list_findings"
        return _FakePaginator([{"findings": self._findings}])


def _aa_finding(fid, rtype, is_public, status="ACTIVE"):
    return {
        "id": fid,
        "resourceType": rtype,
        "isPublic": is_public,
        "status": status,
        "resource": f"arn:aws:xx:::{fid}",
        "principal": {"AWS": "*"},
        "action": ["read"],
    }


def test_active_analyzer_on_second_page_still_yields_its_findings():
    from security_scanner.scanners import scan_resource_policy_exposure

    # The only ACTIVE analyzer is on page two; a NOT_STARTED one occupies page one.
    # Its exposure finding is only surfaced if every analyzer page is read.
    aa = _FakeAA(
        analyzers=[],
        findings=[_aa_finding("f7", "AWS::SNS::Topic", True)],
        analyzer_pages=[
            {"analyzers": [{"arn": "a0", "status": "NOT_STARTED"}]},
            {"analyzers": [{"arn": "a1", "status": "ACTIVE", "type": "ACCOUNT"}]},
        ],
    )
    findings = scan_resource_policy_exposure("us-east-1", aa)
    assert [f.finding_id for f in findings] == ["resource-policy-exposure-f7"]


def test_public_secret_policy_is_critical_and_per_resource():
    from security_scanner.scanners import scan_resource_policy_exposure

    aa = _FakeAA(
        analyzers=[{"arn": "a1", "status": "ACTIVE", "type": "ACCOUNT"}],
        findings=[
            _aa_finding("f1", "AWS::SecretsManager::Secret", True),
            _aa_finding("f2", "AWS::Lambda::Function", True),
        ],
    )
    findings = scan_resource_policy_exposure("us-east-1", aa)
    by_id = {f.finding_id: f for f in findings}
    assert len(findings) == 2
    assert by_id["resource-policy-exposure-f1"].severity == "critical"  # data-bearing + public
    assert by_id["resource-policy-exposure-f2"].severity == "high"  # non-data-bearing + public


def test_cross_account_is_medium_and_identity_types_excluded():
    from security_scanner.scanners import scan_resource_policy_exposure

    aa = _FakeAA(
        analyzers=[{"arn": "a1", "status": "ACTIVE", "type": "ACCOUNT"}],
        findings=[
            _aa_finding("f3", "AWS::SQS::Queue", False),  # cross-account -> medium
            _aa_finding("f4", "AWS::IAM::Role", True),  # identity type -> excluded here
            _aa_finding("f5", "AWS::KMS::Key", True),  # identity type -> excluded here
        ],
    )
    findings = scan_resource_policy_exposure("us-east-1", aa)
    assert [f.finding_id for f in findings] == ["resource-policy-exposure-f3"]
    assert findings[0].severity == "medium"


def test_resource_policy_exposure_skips_findings_without_id():
    from security_scanner.scanners import scan_resource_policy_exposure

    aa = _FakeAA(
        analyzers=[{"arn": "a1", "status": "ACTIVE", "type": "ACCOUNT"}],
        findings=[
            {
                "resourceType": "AWS::SQS::Queue",
                "isPublic": True,
                "status": "ACTIVE",
                "resource": "arn:aws:sqs:::q",
                "principal": {"AWS": "*"},
                "action": ["read"],
            },  # no id
            _aa_finding("f6", "AWS::SNS::Topic", True),
        ],
    )
    findings = scan_resource_policy_exposure("us-east-1", aa)
    # The id-less finding is skipped (no "-None" collision); the valid one still emits.
    assert [f.finding_id for f in findings] == ["resource-policy-exposure-f6"]


def test_resource_policy_exposure_list_analyzers_refused_records_the_action():
    from security_scanner.scanners import scan_resource_policy_exposure

    class _Raises:
        def get_paginator(self, name):
            return _RaisingPaginator()

    with capture_refusals() as rec:
        assert scan_resource_policy_exposure("us-east-1", _Raises()) == []
    assert rec == {"access-analyzer:ListAnalyzers": 1}


class _TwoExternalAnalyzers:
    """Two ACTIVE external-access analyzers; ListFindings fails for `a-bad` with `error`."""

    def __init__(self, error):
        self._error = error

    def get_paginator(self, name):
        error = self._error
        if name == "list_analyzers":
            return _FakePaginator(
                [
                    {
                        "analyzers": [
                            {"arn": "a-bad", "status": "ACTIVE", "type": "ACCOUNT"},
                            {"arn": "a-good", "status": "ACTIVE", "type": "ACCOUNT"},
                        ]
                    }
                ]
            )

        class _P:
            def paginate(self, analyzerArn):
                if analyzerArn == "a-bad":
                    raise error
                return iter([{"findings": [_aa_finding("f1", "AWS::SQS::Queue", True)]}])

        return _P()


def test_resource_policy_exposure_one_refused_analyzer_beside_a_readable_one():
    from security_scanner.scanners import scan_resource_policy_exposure

    aa = _TwoExternalAnalyzers(_denied("ListFindings"))
    with capture_refusals() as rec:
        findings = scan_resource_policy_exposure("us-east-1", aa)
    assert [f.finding_id for f in findings] == ["resource-policy-exposure-f1"]
    assert rec == {"access-analyzer:ListFindings": 1}


def test_resource_policy_exposure_throttled_list_findings_raises():
    from security_scanner.scanners import scan_resource_policy_exposure

    with capture_refusals():
        with pytest.raises(ClientError):
            scan_resource_policy_exposure("us-east-1", _TwoExternalAnalyzers(_throttled("X")))


def test_resource_policy_exposure_throttled_list_analyzers_raises():
    from security_scanner.scanners import scan_resource_policy_exposure

    class _Throttles:
        def get_paginator(self, name):
            class _P:
                def paginate(self, **kwargs):
                    raise _THROTTLE

            return _P()

    with capture_refusals():
        with pytest.raises(ClientError):
            scan_resource_policy_exposure("us-east-1", _Throttles())


def test_one_analyzers_list_findings_failure_does_not_discard_the_others():
    """The #298 shape, reproduced by ordinary analyzer coexistence. One try wrapped the whole
    loop, so when a later analyzer's ListFindings raised (which is expected for the
    unused-access types, where the call is unsupported) the handler returned [] and threw away
    every finding already collected from the external-access analyzer. The function returned
    cleanly, so the runner recorded no error and the run read success with zero findings."""
    from security_scanner.scanners import scan_resource_policy_exposure

    class _TwoAnalyzers:
        def get_paginator(self, name):
            if name == "list_analyzers":
                return _FakePaginator(
                    [
                        {
                            "analyzers": [
                                {"arn": "a-external", "status": "ACTIVE", "type": "ACCOUNT"},
                                {
                                    "arn": "a-unused",
                                    "status": "ACTIVE",
                                    "type": "ACCOUNT_UNUSED_ACCESS",
                                },
                            ]
                        }
                    ]
                )
            assert name == "list_findings"
            return _PerAnalyzerFindings()

    class _PerAnalyzerFindings:
        def paginate(self, analyzerArn):
            if analyzerArn == "a-unused":
                raise ClientError({"Error": {"Code": "ValidationException"}}, "ListFindings")
            return iter([{"findings": [_aa_finding("f1", "AWS::SQS::Queue", True)]}])

    findings = scan_resource_policy_exposure("us-east-1", _TwoAnalyzers())
    assert [f.finding_id for f in findings] == ["resource-policy-exposure-f1"]


def test_an_unused_access_analyzers_findings_are_not_read_at_all():
    """Filtering by type means the unsupported call is never made, so the failure above cannot
    happen in the common case either."""
    from security_scanner.scanners import scan_resource_policy_exposure

    queried: list[str] = []

    class _Recording:
        def get_paginator(self, name):
            if name == "list_analyzers":
                return _FakePaginator(
                    [
                        {
                            "analyzers": [
                                {
                                    "arn": "a-unused",
                                    "status": "ACTIVE",
                                    "type": "ACCOUNT_UNUSED_ACCESS",
                                }
                            ]
                        }
                    ]
                )
            assert name == "list_findings"
            return _Recorder()

    class _Recorder:
        def paginate(self, analyzerArn):
            queried.append(analyzerArn)
            return iter([{"findings": []}])

    assert scan_resource_policy_exposure("us-east-1", _Recording()) == []
    assert queried == []


class TestThePhiDecisionIsRecorded:
    """A finding whose severity turns on PHI must record what that turned on (#449).

    These three grade `critical`/`high` and bump a band when the resource looks PHI-adjacent, so
    the PHI decision IS the severity for them. No run stores a draft severity and findings are
    immutable, which makes `evidence.raw` the only record of why a finding got its grade. Where
    the deciding input is missing, the stored finding is permanently unanalysable, and worse, a
    corpus sweep that classifies a severity change as "identical input" is wrong exactly when the
    unrecorded value is what moved (the trap #393's method section names).

    Each of the three failed differently, which is why all three are covered here rather than
    only the obvious one:

    - EBS snapshots read Tags and Description; the evidence recorded neither.
    - AMIs read Tags and Name; only Name was recorded, so a Tags-driven bump was invisible.
    - RDS snapshots read every value of each detail dict, and those ARE recorded, but the
      evidence is capped at 50 entries, so a match past the cap left no trace.

    `phi_adjacent` per item is the convention `encryption.py` already uses in this agent.
    """

    def test_an_ebs_snapshot_records_whether_it_looked_phi_adjacent(self):
        from security_scanner.scanners import scan_public_ebs_snapshots

        ec2 = _FakeEC2Snapshots(
            [{"Snapshots": [{"SnapshotId": "snap-1", "VolumeId": "vol-1", "Description": "x"}]}]
        )

        raw = scan_public_ebs_snapshots("us-east-1", ec2)[0].evidence.raw

        assert raw[0]["phi_adjacent"] is False

    def test_an_ebs_snapshot_tagged_phi_records_the_match_that_bumped_it(self):
        """The bump is invisible in the stored finding without this: the tag it fired on was
        never written down."""
        from security_scanner.scanners import scan_public_ebs_snapshots

        ec2 = _FakeEC2Snapshots(
            [
                {
                    "Snapshots": [
                        {
                            "SnapshotId": "snap-1",
                            "VolumeId": "vol-1",
                            "Tags": [{"Key": "Name", "Value": "phi-patient-records"}],
                        }
                    ]
                }
            ]
        )

        finding = scan_public_ebs_snapshots("us-east-1", ec2)[0]

        assert finding.evidence.raw[0]["phi_adjacent"] is True
        assert finding.severity == "critical"

    def test_an_ami_records_the_decision_even_when_it_came_from_a_tag(self):
        """Name was recorded and Tags was not, so a Name-driven match happened to be traceable
        and a Tags-driven one was not. Recording the verdict removes the difference."""
        from security_scanner.scanners import scan_public_amis

        ec2 = _FakeEC2Images(
            [
                {
                    "Images": [
                        {
                            "ImageId": "ami-1",
                            "Name": "generic-base-image",
                            "Public": True,
                            "Tags": [{"Key": "data", "Value": "phi"}],
                        }
                    ]
                }
            ]
        )

        finding = scan_public_amis("us-east-1", ec2)[0]

        assert finding.evidence.raw[0]["phi_adjacent"] is True

    def test_a_clean_ami_records_a_false_rather_than_omitting_the_key(self):
        """Absent is not the same as false. An omitted key reads as "this version did not record
        it", which is exactly the ambiguity that makes an old finding unanalysable."""
        from security_scanner.scanners import scan_public_amis

        ec2 = _FakeEC2Images([{"Images": [{"ImageId": "ami-1", "Name": "base", "Public": True}]}])

        assert scan_public_amis("us-east-1", ec2)[0].evidence.raw[0]["phi_adjacent"] is False

    def test_an_rds_snapshot_records_the_verdict_so_the_evidence_cap_cannot_hide_it(self):
        """The detail dicts ARE recorded, so this one looked covered. It is not: the evidence is
        capped at 50 entries, so a PHI match on the 51st snapshot decided the severity and left
        no trace at all. Stamping the verdict on each entry survives the cap."""
        from security_scanner.scanners import scan_public_rds_snapshots

        rds = _FakeRDS(
            [
                {
                    "DBSnapshots": [
                        {"DBSnapshotIdentifier": "snap-phi", "DBInstanceIdentifier": "phi-db"}
                    ]
                }
            ],
            {"snap-phi": ["all"]},
        )

        finding = scan_public_rds_snapshots("us-east-1", rds)[0]

        assert finding.evidence.raw[0]["phi_adjacent"] is True

    def test_a_resource_policy_exposure_records_its_phi_verdict_explicitly(self):
        """This one was already derivable: `resource` is recorded and `looks_phi_adjacent` is a
        pure function of it. Derivable is weaker than recorded, though, and the RDS case proved
        why: an evidence cap, a redaction pass or a helper whose matching rules change all break
        a reconstruction while leaving a stored verdict intact. Recording it also makes the rule
        uniform, so the guard needs no per-site exemption."""
        from security_scanner.scanners import scan_resource_policy_exposure

        phi = _aa_finding("f1", "AWS::SecretsManager::Secret", True)
        phi["resource"] = "arn:aws:secretsmanager:us-east-1:1:secret:phi-patient-exports"
        aa = _FakeAA(
            analyzers=[{"arn": "a1", "status": "ACTIVE", "type": "ACCOUNT"}], findings=[phi]
        )

        finding = scan_resource_policy_exposure("us-east-1", aa)[0]

        assert finding.evidence.raw["phi_adjacent"] is True


# --- The draft is the rubric's base, and a sensitive name is a signal --------------------------
#
# These findings raised their own draft for a sensitive name and recorded no signal, so a fallback
# run showed the raised draft while a reviewed run showed the model's base with nothing added: a
# public AMI named for patient data read `critical` without a review and `high` with one. They now
# draft the base and set `phi_signal`, which the contract adds on both paths. Never
# `compliance_signal` as well: it would count the same name twice.


class TestDataExposureDraftsAtTheRubricBase:
    def test_public_ebs_snapshot(self, both_paths):
        from security_scanner.scanners import scan_public_ebs_snapshots

        for description, phi in (("nightly backup", False), ("patient intake backup", True)):
            ec2 = _FakeEC2Snapshots(
                [{"Snapshots": [{"SnapshotId": "snap-1", "Description": description}]}]
            )
            (finding,) = scan_public_ebs_snapshots("us-east-1", ec2)

            assert finding.severity == "critical"
            assert finding.metadata == {"phi_signal": phi}
            assert both_paths(finding) == ("critical", "critical")

    def test_public_rds_snapshot(self, both_paths):
        from security_scanner.scanners import scan_public_rds_snapshots

        for sid, phi in (("orders-final", False), ("patient-final", True)):
            rds = _FakeRDS([{"DBSnapshots": [_rds_snap(sid)]}], attrs={sid: ["all"]})
            (finding,) = scan_public_rds_snapshots("us-east-1", rds)

            assert finding.severity == "critical"
            assert finding.metadata == {"phi_signal": phi}
            assert both_paths(finding) == ("critical", "critical")

    @pytest.mark.parametrize(
        ("name", "phi", "shown"), [("web", False, "high"), ("patient-portal", True, "critical")]
    )
    def test_public_ami(self, both_paths, name, phi, shown):
        from security_scanner.scanners import scan_public_amis

        ec2 = _FakeEC2Images([{"Images": [{"ImageId": "ami-1", "Name": name, "Public": True}]}])
        (finding,) = scan_public_amis("us-east-1", ec2)

        assert finding.severity == "high"
        assert finding.metadata == {"phi_signal": phi}
        assert both_paths(finding) == (shown, shown)

    @pytest.mark.parametrize(
        ("rtype", "is_public", "fid", "base", "shown"),
        [
            ("AWS::SQS::Queue", True, "orders", "critical", "critical"),
            ("AWS::SQS::Queue", True, "patient-intake", "critical", "critical"),
            ("AWS::Lambda::Function", True, "orders", "high", "high"),
            ("AWS::Lambda::Function", True, "patient-intake", "high", "critical"),
            ("AWS::SQS::Queue", False, "orders", "medium", "medium"),
            ("AWS::SQS::Queue", False, "patient-intake", "medium", "high"),
        ],
    )
    def test_resource_policy_exposure(self, both_paths, rtype, is_public, fid, base, shown):
        from security_scanner.scanners import scan_resource_policy_exposure

        aa = _FakeAA(
            analyzers=[{"arn": "a1", "status": "ACTIVE", "type": "ACCOUNT"}],
            findings=[_aa_finding(fid, rtype, is_public)],
        )
        (finding,) = scan_resource_policy_exposure("us-east-1", aa)

        assert finding.severity == base
        assert finding.metadata == {"phi_signal": fid.startswith("patient")}
        assert both_paths(finding) == (shown, shown)
