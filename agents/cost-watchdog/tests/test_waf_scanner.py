# SPDX-License-Identifier: BUSL-1.1
import boto3
import pytest
from botocore.exceptions import ClientError
from opsybots_agents.refusals import capture_refusals
from opsybots_agents.scanning import PlannedScan, run_scan

from cost_watchdog import runner
from cost_watchdog.scanners import scan_unassociated_waf_acls

ACL_ARN_ASSOCIATED = "arn:aws:wafv2:us-east-1:111122223333:global/webacl/opsybots-dashboard/abc-123"
ACL_ARN_ORPHAN = "arn:aws:wafv2:us-east-1:111122223333:global/webacl/orphan-acl/def-456"


class _FakeWafv2:
    def __init__(self, acls, resources_for_arn=None):
        self._acls = acls
        self._resources_for_arn = resources_for_arn or {}
        self.list_resources_calls: list[tuple[str, str]] = []

    def list_web_acls(self, Scope):
        return {"WebACLs": self._acls}

    def list_resources_for_web_acl(self, WebACLArn, ResourceType):
        self.list_resources_calls.append((WebACLArn, ResourceType))
        arns = self._resources_for_arn.get((WebACLArn, ResourceType), [])
        return {"ResourceArns": arns}


class _FakeDistributionPaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self):
        return iter(self._pages)


class _FakeCloudFront:
    def __init__(self, pages):
        self._pages = pages
        self.get_paginator_calls: list[str] = []

    def get_paginator(self, name):
        self.get_paginator_calls.append(name)
        return _FakeDistributionPaginator(self._pages)


class _RaisingCloudFront:
    def get_paginator(self, name):
        raise ClientError(
            {
                "Error": {
                    "Code": "AccessDenied",
                    "Message": "User: arn:aws:iam::123456789012:user/x is not authorized to perform: cloudfront:ListDistributions on resource: *",
                }
            },
            "ListDistributions",
        )


def _distribution_page(web_acl_ids):
    return {
        "DistributionList": {
            "Items": [{"Id": f"E{i}", "WebACLId": w} for i, w in enumerate(web_acl_ids)]
        }
    }


def test_cloudfront_acl_associated_via_distribution_is_not_reported():
    wafv2 = _FakeWafv2(acls=[{"Name": "opsybots-dashboard", "ARN": ACL_ARN_ASSOCIATED}])
    cloudfront = _FakeCloudFront([_distribution_page([ACL_ARN_ASSOCIATED])])
    findings = scan_unassociated_waf_acls(
        "us-east-1", wafv2, scope="CLOUDFRONT", cloudfront=cloudfront
    )
    assert findings == []
    assert cloudfront.get_paginator_calls == ["list_distributions"]


def test_cloudfront_acl_not_in_any_distribution_is_reported():
    wafv2 = _FakeWafv2(acls=[{"Name": "orphan-acl", "ARN": ACL_ARN_ORPHAN}])
    cloudfront = _FakeCloudFront([_distribution_page([ACL_ARN_ASSOCIATED])])
    findings = scan_unassociated_waf_acls(
        "us-east-1", wafv2, scope="CLOUDFRONT", cloudfront=cloudfront
    )
    assert len(findings) == 1
    assert findings[0].resource.ids == [ACL_ARN_ORPHAN]


def test_a_refused_cloudfront_read_emits_nothing_and_is_recorded():
    # ACLs exist and would look unassociated if we couldn't determine the answer, but we
    # must report NOTHING rather than falsely flag an actively-protecting ACL for deletion.
    wafv2 = _FakeWafv2(acls=[{"Name": "orphan-acl", "ARN": ACL_ARN_ORPHAN}])
    r = run_scan(
        PlannedScan(
            "waf",
            None,
            lambda: scan_unassociated_waf_acls(
                "us-east-1", wafv2, scope="CLOUDFRONT", cloudfront=_RaisingCloudFront()
            ),
        )
    )
    assert r.findings == [] and r.error is None
    assert r.unread == {"cloudfront:ListDistributions": 1}


def test_build_plan_passes_cloudfront_client_to_waf_unassoc_cloudfront(monkeypatch):
    # scan_unassociated_waf_acls fails safe on cloudfront=None (returns []), so a runner.py
    # refactor that drops the cloudfront= kwarg would leave the CLOUDFRONT lens permanently
    # silent: no error, no failing test, no partial run. The five tests above all call the
    # scanner directly and cannot see that. Assert the wiring itself, at the runner boundary.
    captured = {}

    def fake_scan(region, wafv2, scope="REGIONAL", cloudfront=None):
        captured["cloudfront"] = cloudfront
        return []

    monkeypatch.setattr(runner.scanners, "scan_unassociated_waf_acls", fake_scan)
    session = boto3.Session(region_name="us-east-1")
    plan = runner._build_plan("us-east-1", session, "111122223333")
    fn = next(p.fn for p in plan if p.name == "waf_unassoc_cloudfront")
    fn()
    assert captured["cloudfront"] is not None


def test_regional_scope_still_uses_list_resources_for_web_acl():
    acl_arn = "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/my-acl/xyz"
    alb_arn = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/my-alb/abc"
    wafv2 = _FakeWafv2(
        acls=[{"Name": "my-acl", "ARN": acl_arn}],
        resources_for_arn={(acl_arn, "APPLICATION_LOAD_BALANCER"): [alb_arn]},
    )
    findings = scan_unassociated_waf_acls("us-east-1", wafv2, scope="REGIONAL")
    assert findings == []
    assert (acl_arn, "APPLICATION_LOAD_BALANCER") in wafv2.list_resources_calls


def test_mixed_cloudfront_acls_reports_only_unassociated():
    wafv2 = _FakeWafv2(
        acls=[
            {"Name": "opsybots-dashboard", "ARN": ACL_ARN_ASSOCIATED},
            {"Name": "orphan-acl", "ARN": ACL_ARN_ORPHAN},
        ]
    )
    cloudfront = _FakeCloudFront([_distribution_page([ACL_ARN_ASSOCIATED])])
    findings = scan_unassociated_waf_acls(
        "us-east-1", wafv2, scope="CLOUDFRONT", cloudfront=cloudfront
    )
    assert len(findings) == 1
    assert findings[0].resource.ids == [ACL_ARN_ORPHAN]


REGIONAL_ACL = "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/my-acl/xyz"


class _FakeWafv2WithErrors(_FakeWafv2):
    def __init__(self, acls, resources_for_arn=None, errors=(), code="AccessDeniedException"):
        super().__init__(acls, resources_for_arn)
        self._errors = set(errors)  # resource types that raise
        self._code = code

    def list_resources_for_web_acl(self, WebACLArn, ResourceType):
        if ResourceType in self._errors:
            raise ClientError({"Error": {"Code": self._code}}, "ListResourcesForWebACL")
        return super().list_resources_for_web_acl(WebACLArn, ResourceType)


@pytest.mark.parametrize(
    "resource_type",
    ["VERIFIED_ACCESS_INSTANCE", "AGENTCORE_GATEWAY"],
)
def test_regional_association_via_a_newly_queried_resource_type(resource_type):
    """Three of the eight ResourceType values ListResourcesForWebACL accepts were never
    queried, so an ACL attached to one of them read as unassociated waste every run and
    DeleteWebACL would have refused with WAFAssociatedItemException."""
    wafv2 = _FakeWafv2(
        acls=[{"Name": "my-acl", "ARN": REGIONAL_ACL}],
        resources_for_arn={(REGIONAL_ACL, resource_type): ["arn:aws:thing:us-east-1:1:x"]},
    )
    assert scan_unassociated_waf_acls("us-east-1", wafv2, scope="REGIONAL") == []
    assert (REGIONAL_ACL, resource_type) in wafv2.list_resources_calls


def test_a_genuinely_unassociated_regional_acl_is_still_reported():
    """The negative control: widening the query set must not silence the finding."""
    wafv2 = _FakeWafv2(acls=[{"Name": "orphan", "ARN": REGIONAL_ACL}])
    findings = scan_unassociated_waf_acls("us-east-1", wafv2, scope="REGIONAL")
    assert len(findings) == 1 and findings[0].resource.ids == [REGIONAL_ACL]


def test_an_unreadable_resource_type_makes_the_regional_acl_unknown_not_waste():
    """Fail SAFE. An account that has not yet upgraded its stack cannot query
    AGENTCORE_GATEWAY, and swallowing that error left total_assoc at zero, which reports a
    genuinely protecting ACL as waste. That is the dangerous direction, and the CLOUDFRONT
    branch of this same function already states the rule: reporting nothing is correct when we
    do not know the answer."""
    wafv2 = _FakeWafv2WithErrors(
        acls=[{"Name": "maybe-attached", "ARN": REGIONAL_ACL}],
        errors={"AGENTCORE_GATEWAY"},
    )
    with capture_refusals() as unread:
        assert scan_unassociated_waf_acls("us-east-1", wafv2, scope="REGIONAL") == []
    assert unread == {"wafv2:ListResourcesForWebACL": 1}


def test_a_throttled_resource_type_query_raises():
    wafv2 = _FakeWafv2WithErrors(
        acls=[{"Name": "maybe-attached", "ARN": REGIONAL_ACL}],
        errors={"AGENTCORE_GATEWAY"},
        code="ThrottlingException",
    )
    with pytest.raises(ClientError):
        scan_unassociated_waf_acls("us-east-1", wafv2, scope="REGIONAL")


def test_a_cloudfront_acl_attached_to_an_amplify_app_is_not_reported():
    """AWS requires an Amplify app's Web ACL to be CLOUDFRONT-scoped, and Amplify manages its
    CloudFront distribution internally, so it never appears in the customer's own
    list_distributions and the ACL always read as unassociated."""
    wafv2 = _FakeWafv2(
        acls=[{"Name": "amplify-acl", "ARN": ACL_ARN_ORPHAN}],
        resources_for_arn={
            (ACL_ARN_ORPHAN, "AMPLIFY"): ["arn:aws:amplify:us-east-1:111122223333:apps/d123"]
        },
    )
    cloudfront = _FakeCloudFront([_distribution_page([])])
    assert (
        scan_unassociated_waf_acls("us-east-1", wafv2, scope="CLOUDFRONT", cloudfront=cloudfront)
        == []
    )


def test_a_cloudfront_acl_attached_to_neither_is_still_reported():
    wafv2 = _FakeWafv2(acls=[{"Name": "orphan-acl", "ARN": ACL_ARN_ORPHAN}])
    cloudfront = _FakeCloudFront([_distribution_page([])])
    findings = scan_unassociated_waf_acls(
        "us-east-1", wafv2, scope="CLOUDFRONT", cloudfront=cloudfront
    )
    assert len(findings) == 1 and findings[0].resource.ids == [ACL_ARN_ORPHAN]


def test_an_unreadable_amplify_query_makes_the_cloudfront_acl_unknown():
    wafv2 = _FakeWafv2WithErrors(
        acls=[{"Name": "amplify-acl", "ARN": ACL_ARN_ORPHAN}], errors={"AMPLIFY"}
    )
    cloudfront = _FakeCloudFront([_distribution_page([])])
    with capture_refusals() as unread:
        assert (
            scan_unassociated_waf_acls(
                "us-east-1", wafv2, scope="CLOUDFRONT", cloudfront=cloudfront
            )
            == []
        )
    assert unread == {"wafv2:ListResourcesForWebACL": 1}
