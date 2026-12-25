# SPDX-License-Identifier: Apache-2.0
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
    def __init__(
        self, acls, resources_for_arn=None, errors=(), code="AccessDeniedException", message=None
    ):
        super().__init__(acls, resources_for_arn)
        self._errors = set(errors)  # resource types that raise
        self._code = code
        self._message = message

    def list_resources_for_web_acl(self, WebACLArn, ResourceType):
        if ResourceType in self._errors:
            self.list_resources_calls.append((WebACLArn, ResourceType))
            error = {"Code": self._code}
            if self._message is not None:
                error["Message"] = self._message
            raise ClientError({"Error": error}, "ListResourcesForWebACL")
        return super().list_resources_for_web_acl(WebACLArn, ResourceType)


@pytest.mark.parametrize(
    "resource_type",
    ["VERIFIED_ACCESS_INSTANCE", "AGENTCORE_GATEWAY", "ELB_PROXY"],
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
    assert unread == {"bedrock-agentcore:GatewayListResourcesForWebACL": 1}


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
    assert unread == {"amplify:ListResourcesForWebACL": 1}


# The permission ListResourcesForWebACL checks besides wafv2's own, per resource type, from "Permissions
# for ListResourcesForWebACL" in the WAF Developer Guide. A refusal names the protected resource's own
# service action, because the role already grants wafv2:List* and that is what an operator must add.
# On v1.1.0 every Cognito and App Runner refusal was recorded as wafv2:ListResourcesForWebACL.
REGIONAL_READS = {
    "APPLICATION_LOAD_BALANCER": "elasticloadbalancing:DescribeWebACLAssociation",
    "API_GATEWAY": "wafv2:ListResourcesForWebACL",
    "APPSYNC": "appsync:ListResourcesForWebACL",
    "COGNITO_USER_POOL": "cognito-idp:ListResourcesForWebACL",
    "APP_RUNNER_SERVICE": "apprunner:ListAssociatedServicesForWebAcl",
    "VERIFIED_ACCESS_INSTANCE": "ec2:DescribeVerifiedAccessInstanceWebAclAssociations",
    "AGENTCORE_GATEWAY": "bedrock-agentcore:GatewayListResourcesForWebACL",
    "ELB_PROXY": "elasticloadbalancing:ListProxyWafAssociations",
}
CLOUDFRONT_READS = {
    "AMPLIFY": "amplify:ListResourcesForWebACL",
    "AMPLIFY_GEN_3": "amplifygen3:ListResourcesForWebACL",
}


@pytest.mark.parametrize("resource_type,action", sorted(REGIONAL_READS.items()))
def test_a_refused_regional_type_records_its_own_service_action(resource_type, action):
    wafv2 = _FakeWafv2WithErrors(
        acls=[{"Name": "maybe-attached", "ARN": REGIONAL_ACL}], errors={resource_type}
    )
    with capture_refusals() as unread:
        assert scan_unassociated_waf_acls("us-east-1", wafv2, scope="REGIONAL") == []
    assert unread == {action: 1}


@pytest.mark.parametrize("resource_type,action", sorted(CLOUDFRONT_READS.items()))
def test_a_refused_cloudfront_type_records_its_own_service_action(resource_type, action):
    wafv2 = _FakeWafv2WithErrors(
        acls=[{"Name": "maybe-attached", "ARN": ACL_ARN_ORPHAN}], errors={resource_type}
    )
    cloudfront = _FakeCloudFront([_distribution_page([])])
    with capture_refusals() as unread:
        found = scan_unassociated_waf_acls(
            "us-east-1", wafv2, scope="CLOUDFRONT", cloudfront=cloudfront
        )
    assert found == [] and unread == {action: 1}


def test_every_regional_and_cloudfront_type_is_queried():
    """The whole ResourceType enum botocore accepts, split by the scope AWS allows each in."""
    regional = _FakeWafv2(acls=[{"Name": "orphan", "ARN": REGIONAL_ACL}])
    scan_unassociated_waf_acls("us-east-1", regional, scope="REGIONAL")
    assert {rt for _, rt in regional.list_resources_calls} == set(REGIONAL_READS)
    global_ = _FakeWafv2(acls=[{"Name": "orphan", "ARN": ACL_ARN_ORPHAN}])
    scan_unassociated_waf_acls(
        "us-east-1",
        global_,
        scope="CLOUDFRONT",
        cloudfront=_FakeCloudFront([_distribution_page([])]),
    )
    assert {rt for _, rt in global_.list_resources_calls} == set(CLOUDFRONT_READS)


def test_a_cloudfront_acl_attached_to_an_amplify_gen_3_app_is_not_reported():
    wafv2 = _FakeWafv2(
        acls=[{"Name": "gen3-acl", "ARN": ACL_ARN_ORPHAN}],
        resources_for_arn={
            (ACL_ARN_ORPHAN, "AMPLIFY_GEN_3"): ["arn:aws:amplifygen3:us-east-1:111122223333:app/x"]
        },
    )
    cloudfront = _FakeCloudFront([_distribution_page([])])
    assert (
        scan_unassociated_waf_acls("us-east-1", wafv2, scope="CLOUDFRONT", cloudfront=cloudfront)
        == []
    )


NOT_IN_REGION = "The resource is not supported in current region"


def test_a_type_the_region_does_not_offer_is_an_answer_of_none():
    """App Runner does not exist in sa-east-1, and WAF says so with WAFInvalidParameterException.
    No resource of that type can be attached there, so the ACL is still judged on the rest: here
    it protects nothing and is reported, and nothing is recorded as unread."""
    wafv2 = _FakeWafv2WithErrors(
        acls=[{"Name": "orphan", "ARN": REGIONAL_ACL}],
        errors={"APP_RUNNER_SERVICE", "ELB_PROXY"},
        code="WAFInvalidParameterException",
        message=NOT_IN_REGION,
    )
    with capture_refusals() as unread:
        findings = scan_unassociated_waf_acls("sa-east-1", wafv2, scope="REGIONAL")
    assert len(findings) == 1 and findings[0].resource.ids == [REGIONAL_ACL]
    assert unread == {}


def test_a_type_the_region_does_not_offer_does_not_hide_an_association():
    wafv2 = _FakeWafv2WithErrors(
        acls=[{"Name": "attached", "ARN": REGIONAL_ACL}],
        resources_for_arn={(REGIONAL_ACL, "API_GATEWAY"): ["arn:aws:apigateway:sa-east-1::/x"]},
        errors={"APP_RUNNER_SERVICE"},
        code="WAFInvalidParameterException",
        message=NOT_IN_REGION,
    )
    assert scan_unassociated_waf_acls("sa-east-1", wafv2, scope="REGIONAL") == []


@pytest.mark.parametrize(
    "message",
    [
        "The WebACL must be in global scope (CLOUDFRONT). Check your WebACL and try again.",
        None,
    ],
    ids=["wrong-scope", "no-message"],
)
def test_any_other_invalid_parameter_error_raises(message):
    """Only the not-in-this-region message is an answer. Any other invalid parameter is a defect
    in the query, and swallowing it would report a protecting ACL as waste."""
    wafv2 = _FakeWafv2WithErrors(
        acls=[{"Name": "maybe-attached", "ARN": REGIONAL_ACL}],
        errors={"APP_RUNNER_SERVICE"},
        code="WAFInvalidParameterException",
        message=message,
    )
    with pytest.raises(ClientError):
        scan_unassociated_waf_acls("us-east-1", wafv2, scope="REGIONAL")
