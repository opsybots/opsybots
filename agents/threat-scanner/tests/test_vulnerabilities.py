# SPDX-License-Identifier: Apache-2.0
import pytest
from botocore.exceptions import ClientError, ReadTimeoutError

from opsybots_agents.refusals import capture_refusals
from threat_scanner.scanners.vulnerabilities import scan_inspector_vulnerabilities


class _FakeInspector:
    """Serves aggregation rows by type. `state` drives batch_get_account_status."""

    def __init__(self, state="ENABLED", by_type=None):
        self._state = state
        self._by_type = by_type or {}

    def batch_get_account_status(self):
        return {"accounts": [{"state": {"status": self._state}}]}

    def list_finding_aggregations(self, **kwargs):
        rows = self._by_type.get(kwargs["aggregationType"], [])
        key = {
            "REPOSITORY": "repositoryAggregation",
            "AWS_EC2_INSTANCE": "awsEc2InstanceAggregation",
            "AWS_LAMBDA_FUNCTION": "awsLambdaFunctionAggregation",
            "LAMBDA_LAYER": "lambdaLayerAggregation",
            "ACCOUNT": "accountAggregation",
            "CODE_REPOSITORY": "codeRepositoryAggregation",
        }[kwargs["aggregationType"]]
        return {"responses": [{key: r} for r in rows]}


def _counts(critical=0, high=0, medium=0):
    return {"all": critical + high + medium, "critical": critical, "high": high, "medium": medium}


def _by_id(findings):
    return {f.finding_id: f for f in findings}


def test_disabled_emits_one_low_nudge():
    out = scan_inspector_vulnerabilities("us-east-1", _FakeInspector(state="DISABLED"))
    assert len(out) == 1
    assert out[0].severity == "low"
    assert out[0].finding_id == "threat-inspector-disabled-us-east-1"
    assert "disabled" in out[0].tags


def test_repository_with_criticals_gets_its_own_finding():
    inspector = _FakeInspector(
        by_type={
            "REPOSITORY": [
                {
                    "repository": "ui",
                    "affectedImages": 24,
                    "severityCounts": _counts(critical=5042, high=29868),
                }
            ],
            "ACCOUNT": [{"severityCounts": _counts(critical=5042, high=29868)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    repo = [f for f in out if "repository" in f.tags]
    assert len(repo) == 1
    assert repo[0].severity == "high"
    assert repo[0].resource.ids == ["ui"]
    assert repo[0].evidence.raw["critical"] == 5042
    assert repo[0].evidence.raw["affected_images"] == 24


def test_units_without_critical_or_high_roll_into_one_summary():
    inspector = _FakeInspector(
        by_type={
            "REPOSITORY": [
                {"repository": "a", "affectedImages": 1, "severityCounts": _counts(medium=3)},
                {"repository": "b", "affectedImages": 1, "severityCounts": _counts(medium=1)},
            ],
            "ACCOUNT": [{"severityCounts": _counts(medium=4)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    summaries = [f for f in out if f.finding_id == "threat-vuln-minor-repository-us-east-1"]
    assert len(summaries) == 1
    assert summaries[0].severity == "medium"
    assert sorted(summaries[0].resource.ids) == ["a", "b"]
    assert not [
        f for f in out if "repository" in f.tags and f.finding_id != summaries[0].finding_id
    ]


def test_high_only_unit_still_gets_its_own_finding():
    inspector = _FakeInspector(
        by_type={
            "REPOSITORY": [
                {"repository": "ui", "affectedImages": 2, "severityCounts": _counts(high=7)}
            ],
            "ACCOUNT": [{"severityCounts": _counts(high=7)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    repo = [f for f in out if "repository" in f.tags]
    assert len(repo) == 1
    assert repo[0].severity == "medium"


def test_single_critical_unit_still_gets_its_own_finding():
    """Boundary case for the major/minor split: a lone critical must not fold into the summary.

    It drafts `high` like any other critical-bearing unit. The count is not the severity (#378).
    """
    inspector = _FakeInspector(
        by_type={
            "REPOSITORY": [
                {"repository": "ui", "affectedImages": 1, "severityCounts": _counts(critical=1)}
            ],
            "ACCOUNT": [{"severityCounts": _counts(critical=1)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    repo = [f for f in out if "repository" in f.tags]
    assert len(repo) == 1
    assert repo[0].severity == "high"
    assert not [f for f in out if f.finding_id == "threat-vuln-minor-repository-us-east-1"]


def test_ec2_tags_become_prod_and_phi_signals():
    inspector = _FakeInspector(
        by_type={
            "AWS_EC2_INSTANCE": [
                {
                    "instanceId": "i-0123456789abcdef0",
                    "instanceTags": {"Environment": "production", "Compliance": "HIPAA"},
                    "severityCounts": _counts(high=4),
                }
            ],
            "ACCOUNT": [{"severityCounts": _counts(high=4)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    ec2 = [f for f in out if "ec2" in f.tags]
    assert len(ec2) == 1
    assert ec2[0].metadata["prod_signal"] is True
    assert ec2[0].metadata["phi_signal"] is True


def test_ec2_without_marking_tags_sets_signals_false():
    inspector = _FakeInspector(
        by_type={
            "AWS_EC2_INSTANCE": [
                {
                    "instanceId": "i-1",
                    "instanceTags": {"Environment": "dev", "Compliance": "n/a"},
                    "severityCounts": _counts(high=1),
                }
            ],
            "ACCOUNT": [{"severityCounts": _counts(high=1)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    ec2 = [f for f in out if "ec2" in f.tags]
    assert ec2[0].metadata["prod_signal"] is False
    assert ec2[0].metadata["phi_signal"] is False


def test_no_aggregation_rows_emits_nothing():
    inspector = _FakeInspector(by_type={"ACCOUNT": [{"severityCounts": _counts()}]})
    assert scan_inspector_vulnerabilities("us-east-1", inspector) == []


def test_finding_ids_are_stable_across_runs():
    def build():
        return _FakeInspector(
            by_type={
                "REPOSITORY": [
                    {"repository": "ui", "affectedImages": 1, "severityCounts": _counts(critical=1)}
                ],
                "ACCOUNT": [{"severityCounts": _counts(critical=1)}],
            }
        )

    first = _by_id(scan_inspector_vulnerabilities("us-east-1", build()))
    second = _by_id(scan_inspector_vulnerabilities("us-east-1", build()))
    assert set(first) == set(second)


def _fn(name, critical=0, high=0, medium=0):
    return {"functionName": name, "severityCounts": _counts(critical, high, medium)}


def _layer(name, arn, critical=0, high=0):
    return {"functionName": name, "layerArn": arn, "severityCounts": _counts(critical, high)}


def test_functions_sharing_a_layer_become_one_finding():
    inspector = _FakeInspector(
        by_type={
            "AWS_LAMBDA_FUNCTION": [_fn("a", critical=4), _fn("b", critical=5)],
            "LAMBDA_LAYER": [
                _layer("a", "arn:layer:nodejs:38", critical=4),
                _layer("b", "arn:layer:nodejs:38", critical=4),
            ],
            "ACCOUNT": [{"severityCounts": _counts(critical=9)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    lam = [f for f in out if "lambda" in f.tags]
    assert len(lam) == 1
    assert sorted(lam[0].resource.ids) == ["a", "b"]
    assert "arn:layer:nodejs:38" in lam[0].title


def test_layer_group_counts_come_from_function_rows_not_layer_rows():
    # b has 5 critical but the layer only explains 4 of them. The group must report 9, not 8.
    inspector = _FakeInspector(
        by_type={
            "AWS_LAMBDA_FUNCTION": [_fn("a", critical=4), _fn("b", critical=5)],
            "LAMBDA_LAYER": [
                _layer("a", "arn:layer:nodejs:38", critical=4),
                _layer("b", "arn:layer:nodejs:38", critical=4),
            ],
            "ACCOUNT": [{"severityCounts": _counts(critical=9)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    lam = [f for f in out if "lambda" in f.tags][0]
    assert lam.evidence.raw["critical"] == 9


def test_function_without_a_layer_gets_its_own_finding():
    inspector = _FakeInspector(
        by_type={
            "AWS_LAMBDA_FUNCTION": [_fn("solo", critical=2)],
            "LAMBDA_LAYER": [],
            "ACCOUNT": [{"severityCounts": _counts(critical=2)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    lam = [f for f in out if "lambda" in f.tags]
    assert len(lam) == 1
    assert lam[0].resource.ids == ["solo"]
    assert "solo" in lam[0].title


def test_function_under_two_layers_is_assigned_to_the_worst_one():
    inspector = _FakeInspector(
        by_type={
            "AWS_LAMBDA_FUNCTION": [_fn("a", critical=10)],
            "LAMBDA_LAYER": [
                _layer("a", "arn:layer:small", critical=1),
                _layer("a", "arn:layer:big", critical=9),
            ],
            "ACCOUNT": [{"severityCounts": _counts(critical=10)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    lam = [f for f in out if "lambda" in f.tags]
    assert len(lam) == 1
    assert "arn:layer:big" in lam[0].title


def test_worst_layer_selection_does_not_depend_on_row_order():
    # Same shape as the test above but with the bigger layer listed FIRST. A mutant that
    # picks "whichever row is seen last" happens to agree with the correct answer when the
    # worst layer is listed last, as it is above, so this exists to catch that case too.
    inspector = _FakeInspector(
        by_type={
            "AWS_LAMBDA_FUNCTION": [_fn("a", critical=10)],
            "LAMBDA_LAYER": [
                _layer("a", "arn:layer:big", critical=9),
                _layer("a", "arn:layer:small", critical=1),
            ],
            "ACCOUNT": [{"severityCounts": _counts(critical=10)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    lam = [f for f in out if "lambda" in f.tags]
    assert len(lam) == 1
    assert "arn:layer:big" in lam[0].title


def test_lambda_functions_are_never_counted_twice():
    inspector = _FakeInspector(
        by_type={
            "AWS_LAMBDA_FUNCTION": [
                _fn("a", critical=3),
                _fn("b", critical=3),
                _fn("c", critical=3),
            ],
            "LAMBDA_LAYER": [
                _layer("a", "arn:layer:x", critical=3),
                _layer("b", "arn:layer:x", critical=3),
            ],
            "ACCOUNT": [{"severityCounts": _counts(critical=9)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    lam = [f for f in out if "lambda" in f.tags]
    named = [i for f in lam for i in f.resource.ids]
    assert sorted(named) == ["a", "b", "c"]
    assert sum(f.evidence.raw["critical"] for f in lam) == 9


def test_prod_signal_matches_fleet_tokens_by_substring():
    for value in ("prd", "production-web", "live-1", "PRODUCTION"):
        inspector = _FakeInspector(
            by_type={
                "AWS_EC2_INSTANCE": [
                    {
                        "instanceId": "i-1",
                        "instanceTags": {"Environment": value},
                        "severityCounts": _counts(high=1),
                    }
                ],
                "ACCOUNT": [{"severityCounts": _counts(high=1)}],
            }
        )
        out = scan_inspector_vulnerabilities("us-east-1", inspector)
        ec2 = [f for f in out if "ec2" in f.tags]
        assert ec2[0].metadata["prod_signal"] is True, value


def test_prod_signal_stays_false_for_non_prod_tags():
    for value in ("dev", "staging", "test"):
        inspector = _FakeInspector(
            by_type={
                "AWS_EC2_INSTANCE": [
                    {
                        "instanceId": "i-1",
                        "instanceTags": {"Environment": value},
                        "severityCounts": _counts(high=1),
                    }
                ],
                "ACCOUNT": [{"severityCounts": _counts(high=1)}],
            }
        )
        out = scan_inspector_vulnerabilities("us-east-1", inspector)
        ec2 = [f for f in out if "ec2" in f.tags]
        assert ec2[0].metadata["prod_signal"] is False, value


def test_prod_signal_ignores_matching_substrings_on_non_environment_keys():
    # Ordinary business tags whose VALUE happens to contain a prod token. None of these are
    # environment tags, so none should read as a production signal.
    cases = {
        "Team": "product",
        "CostCenter": "delivery",
        "Project": "livestream-service",
        "Owner": "prodigy-team",
    }
    for key, value in cases.items():
        inspector = _FakeInspector(
            by_type={
                "AWS_EC2_INSTANCE": [
                    {
                        "instanceId": "i-1",
                        "instanceTags": {key: value},
                        "severityCounts": _counts(high=1),
                    }
                ],
                "ACCOUNT": [{"severityCounts": _counts(high=1)}],
            }
        )
        out = scan_inspector_vulnerabilities("us-east-1", inspector)
        ec2 = [f for f in out if "ec2" in f.tags]
        assert ec2[0].metadata["prod_signal"] is False, f"{key}={value}"


def test_reconciles_silently_when_totals_match():
    inspector = _FakeInspector(
        by_type={
            "REPOSITORY": [
                {"repository": "ui", "affectedImages": 1, "severityCounts": _counts(critical=5)}
            ],
            "ACCOUNT": [{"severityCounts": _counts(critical=5)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    assert not [f for f in out if "reconciliation" in f.tags]


def test_shortfall_emits_a_coverage_finding():
    inspector = _FakeInspector(
        by_type={
            "REPOSITORY": [
                {"repository": "ui", "affectedImages": 1, "severityCounts": _counts(critical=5)}
            ],
            "ACCOUNT": [{"severityCounts": _counts(critical=900)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    gap = [f for f in out if "reconciliation" in f.tags]
    assert len(gap) == 1
    assert gap[0].finding_id == "threat-vuln-reconciliation-us-east-1"
    assert gap[0].evidence.raw["accounted"]["critical"] == 5
    assert gap[0].evidence.raw["account_total"]["critical"] == 900


def test_shortfall_does_not_suppress_the_other_findings():
    inspector = _FakeInspector(
        by_type={
            "REPOSITORY": [
                {"repository": "ui", "affectedImages": 1, "severityCounts": _counts(critical=5)}
            ],
            "ACCOUNT": [{"severityCounts": _counts(critical=900)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    assert [f for f in out if "repository" in f.tags]


def test_account_aggregation_failure_is_not_fatal():
    class _Failing(_FakeInspector):
        def list_finding_aggregations(self, **kwargs):
            if kwargs["aggregationType"] == "ACCOUNT":
                raise ClientError({"Error": {"Code": "AccessDenied"}}, "ListFindingAggregations")
            return super().list_finding_aggregations(**kwargs)

    inspector = _Failing(
        by_type={
            "REPOSITORY": [
                {"repository": "ui", "affectedImages": 1, "severityCounts": _counts(critical=5)}
            ]
        }
    )
    with capture_refusals() as rec:
        out = scan_inspector_vulnerabilities("us-east-1", inspector)
    assert [f for f in out if "repository" in f.tags]
    assert not [f for f in out if "reconciliation" in f.tags]
    # The refusal is recorded (the reconciliation could not run), and the unit findings stay.
    assert rec == {"inspector2:ListFindingAggregations": 1}


def test_a_refused_code_repository_read_is_recorded_and_the_gap_still_reports():
    class _NoCode(_FakeInspector):
        def list_finding_aggregations(self, **kwargs):
            if kwargs["aggregationType"] == "CODE_REPOSITORY":
                raise ClientError(
                    {"Error": {"Code": "AccessDeniedException"}}, "ListFindingAggregations"
                )
            return super().list_finding_aggregations(**kwargs)

    inspector = _NoCode(
        by_type={
            "REPOSITORY": [
                {"repository": "ui", "affectedImages": 1, "severityCounts": _counts(critical=5)}
            ],
            "ACCOUNT": [{"severityCounts": _counts(critical=900)}],
        }
    )
    with capture_refusals() as rec:
        out = scan_inspector_vulnerabilities("us-east-1", inspector)
    assert len([f for f in out if "reconciliation" in f.tags]) == 1
    assert rec == {"inspector2:ListFindingAggregations": 1}


def test_a_refused_account_status_read_is_recorded_not_passed():
    class _Denied(_FakeInspector):
        def batch_get_account_status(self):
            raise ClientError({"Error": {"Code": "AccessDeniedException"}}, "BatchGetAccountStatus")

    with capture_refusals() as rec:
        assert scan_inspector_vulnerabilities("us-east-1", _Denied()) == []
    assert rec == {"inspector2:BatchGetAccountStatus": 1}


def test_throttling_on_the_account_status_read_raises():
    class _Throttled(_FakeInspector):
        def batch_get_account_status(self):
            raise ClientError({"Error": {"Code": "ThrottlingException"}}, "BatchGetAccountStatus")

    with capture_refusals() as rec, pytest.raises(ClientError):
        scan_inspector_vulnerabilities("us-east-1", _Throttled())
    assert rec == {}


def test_layer_rows_are_not_added_to_the_reconciliation_total():
    # Layer rows re-describe findings the function rows already count. Adding both would
    # overstate what the lens accounted for and mask a real shortfall.
    inspector = _FakeInspector(
        by_type={
            "AWS_LAMBDA_FUNCTION": [_fn("a", critical=4)],
            "LAMBDA_LAYER": [_layer("a", "arn:layer:x", critical=4)],
            "ACCOUNT": [{"severityCounts": _counts(critical=8)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    gap = [f for f in out if "reconciliation" in f.tags]
    assert len(gap) == 1
    assert gap[0].evidence.raw["accounted"]["critical"] == 4
    assert gap[0].evidence.raw["unaccounted"]["critical"] == 4


def test_shortfall_visible_only_in_all_still_emits_the_coverage_finding():
    # Every compared tier matches exactly; the only discrepancy is in Inspector's own "all"
    # total, which also folds in severities with no tier of their own (INFORMATIONAL,
    # UNTRIAGED). A comparison over the tiers alone would report this as reconciled while 800
    # findings go undescribed, which is the exact class of gap this check exists to catch.
    inspector = _FakeInspector(
        by_type={
            "REPOSITORY": [
                {
                    "repository": "ui",
                    "affectedImages": 1,
                    "severityCounts": {"all": 100, "critical": 1},
                }
            ],
            "ACCOUNT": [{"severityCounts": {"all": 900, "critical": 1}}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    gap = [f for f in out if "reconciliation" in f.tags]
    assert len(gap) == 1
    assert gap[0].evidence.raw["unaccounted"]["all"] == 800
    assert gap[0].evidence.raw["unaccounted"]["critical"] == 0


def test_lambda_finding_reports_the_true_all_total_not_zero():
    # sum_counts previously dropped "all", so a grouped Lambda finding always reported 0 active
    # findings in both its evidence and its customer-facing description regardless of the real
    # total. Assert on the description text, since that is what the customer reads.
    inspector = _FakeInspector(
        by_type={
            "AWS_LAMBDA_FUNCTION": [_fn("a", critical=4, high=26)],
            "ACCOUNT": [{"severityCounts": _counts(critical=4, high=26)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    lam = [f for f in out if "lambda" in f.tags][0]
    assert lam.evidence.raw["all"] == 30
    assert "Inspector reports 30 active findings on this lambda function" in lam.description


def test_non_client_error_from_account_fetch_does_not_lose_other_findings():
    # ReadTimeoutError, ConnectTimeoutError and EndpointConnectionError are BotoCoreError, not
    # ClientError. A catch scoped to ClientError only lets one of these propagate out of
    # scan_inspector_vulnerabilities, which discards every finding the lens already computed for
    # the region over a transient network blip on an advisory check.
    class _TimingOut(_FakeInspector):
        def list_finding_aggregations(self, **kwargs):
            if kwargs["aggregationType"] == "ACCOUNT":
                raise ReadTimeoutError(endpoint_url="https://inspector2.us-east-1.amazonaws.com")
            return super().list_finding_aggregations(**kwargs)

    inspector = _TimingOut(
        by_type={
            "REPOSITORY": [
                {"repository": "ui", "affectedImages": 1, "severityCounts": _counts(critical=5)}
            ]
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    assert [f for f in out if "repository" in f.tags]
    assert not [f for f in out if "reconciliation" in f.tags]


def test_zero_account_total_is_treated_as_unknown_not_reconciled():
    # A present ACCOUNT row with no severityCounts is a broken reference, not evidence the
    # account has no findings. It must not silently read as reconciled, and it must not be
    # mistaken for a shortfall either: no reconciliation finding either way, and the repository
    # finding that was already computed must survive.
    inspector = _FakeInspector(
        by_type={
            "REPOSITORY": [
                {"repository": "ui", "affectedImages": 1, "severityCounts": _counts(critical=5)}
            ],
            "ACCOUNT": [{}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    assert not [f for f in out if "reconciliation" in f.tags]
    assert [f for f in out if "repository" in f.tags]


def test_aggregation_failure_propagates_instead_of_reporting_an_all_clear():
    # Inspector is verified ENABLED through a different permission, so control reaches the
    # aggregation fetch on every account that has Inspector on. Swallowing a ClientError here
    # returns an empty list, which the runner records as a clean lens: run_status success, no
    # scanner error, zero vulnerability findings, on an account that may hold six figures of
    # them. inspector2:ListFindingAggregations is new in this release and has never been
    # deployed, so an account whose stack lacks it is the expected case, not a rare one.
    class _DeniedAggregations(_FakeInspector):
        def list_finding_aggregations(self, **kwargs):
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException"}}, "ListFindingAggregations"
            )

    with pytest.raises(ClientError):
        scan_inspector_vulnerabilities("us-east-1", _DeniedAggregations())


def test_shared_layer_prose_attributes_counts_to_the_functions_not_the_layer():
    # Counts on a layer group are the sum across its member functions, and include each
    # function's own bundled-dependency CVEs, which the layer does not explain. Prose reading
    # "911 active findings on this lambda layer" overstates the layer: Inspector's own console,
    # filtered to that layer, reports fewer, so a customer cross-checking concludes the agent
    # inflates counts.
    inspector = _FakeInspector(
        by_type={
            "AWS_LAMBDA_FUNCTION": [_fn("a", critical=4, high=6), _fn("b", critical=5, high=15)],
            "LAMBDA_LAYER": [
                _layer("a", "arn:layer:nodejs:38", critical=4),
                _layer("b", "arn:layer:nodejs:38", critical=4),
            ],
            "ACCOUNT": [{"severityCounts": _counts(critical=9, high=21)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    lam = [f for f in out if "lambda" in f.tags][0]
    # The counts themselves are unchanged: both functions' findings, in full.
    assert lam.evidence.raw["critical"] == 9
    assert lam.evidence.raw["all"] == 30
    # The title names the function scope the counts belong to.
    assert "arn:layer:nodejs:38 across 2 functions" in lam.title
    # The description never claims the findings are on the layer.
    assert "on this lambda layer" not in lam.description.lower()
    assert "across the 2 functions that share this layer" in lam.description


def test_per_function_prose_still_reads_naturally():
    inspector = _FakeInspector(
        by_type={
            "AWS_LAMBDA_FUNCTION": [_fn("solo", critical=2, high=3)],
            "LAMBDA_LAYER": [],
            "ACCOUNT": [{"severityCounts": _counts(critical=2, high=3)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    lam = [f for f in out if "lambda" in f.tags][0]
    assert lam.title == "Lambda function solo: 2 critical, 3 high vulnerabilities in us-east-1"
    assert "Inspector reports 5 active findings on this lambda function" in lam.description


def test_a_shortfall_fully_explained_by_code_security_emits_no_finding():
    """Inspector Code Security is a real, separately-activated capability, and the unfiltered
    ACCOUNT aggregation counts its findings while this lens does not describe them. The result
    was a standing "vulnerability reporting is incomplete" notice on every run, blaming the
    agent, that no customer action could clear short of disabling Code Security."""
    inspector = _FakeInspector(
        by_type={
            "REPOSITORY": [
                {"repository": "ui", "affectedImages": 1, "severityCounts": _counts(critical=5)}
            ],
            "CODE_REPOSITORY": [{"severityCounts": _counts(critical=10)}],
            "ACCOUNT": [{"severityCounts": _counts(critical=15)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    assert not [f for f in out if "reconciliation" in f.tags]
    assert [f for f in out if "repository" in f.tags]


def test_a_shortfall_only_partly_explained_by_code_security_still_emits():
    """The residual must still be reported, and at the residual size: subtracting the code
    findings must not turn a real gap into silence."""
    inspector = _FakeInspector(
        by_type={
            "REPOSITORY": [
                {"repository": "ui", "affectedImages": 1, "severityCounts": _counts(critical=5)}
            ],
            "CODE_REPOSITORY": [{"severityCounts": _counts(critical=10)}],
            "ACCOUNT": [{"severityCounts": _counts(critical=100)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    gap = [f for f in out if "reconciliation" in f.tags]
    assert len(gap) == 1
    assert gap[0].evidence.raw["unaccounted"]["critical"] == 85


def test_a_code_security_fetch_failure_still_reports_the_shortfall():
    """Advisory by design: if the explanation cannot be read, report the gap rather than
    assume it away."""

    class _NoCodeAgg(_FakeInspector):
        def list_finding_aggregations(self, **kwargs):
            if kwargs["aggregationType"] == "CODE_REPOSITORY":
                raise ClientError(
                    {"Error": {"Code": "ValidationException"}}, "ListFindingAggregations"
                )
            return super().list_finding_aggregations(**kwargs)

    inspector = _NoCodeAgg(
        by_type={
            "REPOSITORY": [
                {"repository": "ui", "affectedImages": 1, "severityCounts": _counts(critical=5)}
            ],
            "ACCOUNT": [{"severityCounts": _counts(critical=900)}],
        }
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    assert len([f for f in out if "reconciliation" in f.tags]) == 1


@pytest.mark.parametrize("state", ["ENABLING", "DISABLING", "SUSPENDING"])
def test_a_transitional_inspector_state_emits_a_coverage_disclosure_not_silence(state):
    """The Status enum has six values and the three transitional ones each carry a matching
    _IN_PROGRESS error code, so they are in-flight rather than steady states. Telling an
    account mid-activation to "Enable Amazon Inspector in this region" recommends something
    already under way.

    Returning [] outright was itself the "digest looks complete and is not" failure this agent
    exists to avoid: an empty list makes build_check_results record the check as `pass`, which is
    indistinguishable from a genuinely clean account for as long as the account stays in this
    state, and AWS publishes no maximum transition duration. The lens must say it did not look,
    the same way a reconciliation shortfall or a truncated read already discloses itself."""
    out = scan_inspector_vulnerabilities("us-east-1", _FakeInspector(state=state))
    assert len(out) == 1
    assert "coverage" in out[0].tags
    assert state in out[0].description
    # `coverage` puts this in SEVERITY_PINNED_TAGS, so this severity is the one that ships
    # regardless of model review; it must sit at or below threat-inspector-disabled ("low"),
    # never above it, since a transient state needing no action must not outrank a real,
    # customer-fixable posture gap.
    assert out[0].severity == "low"


def test_a_transitional_state_short_circuits_before_any_vulnerability_read():
    """The disclosure must be the ONLY finding, even when there is real vulnerability data the
    lens would otherwise have reported: the early return has to fire before the REPOSITORY/
    EC2/Lambda reads, not merely before the recommendation text, or a workload's vulnerabilities
    could leak through as a false, unassessed 'no findings' quiet."""
    inspector = _FakeInspector(
        state="ENABLING",
        by_type={
            "REPOSITORY": [
                {"repository": "ui", "affectedImages": 1, "severityCounts": _counts(critical=5)}
            ],
        },
    )
    out = scan_inspector_vulnerabilities("us-east-1", inspector)
    assert len(out) == 1
    assert "coverage" in out[0].tags
    assert not [f for f in out if "repository" in f.tags]


@pytest.mark.parametrize("state", ["DISABLED", "SUSPENDED"])
def test_a_settled_off_state_still_emits_the_nudge(state):
    """The negative control: these two are the states a customer can act on."""
    out = scan_inspector_vulnerabilities("us-east-1", _FakeInspector(state=state))
    assert [f.finding_id for f in out] == ["threat-inspector-disabled-us-east-1"]
