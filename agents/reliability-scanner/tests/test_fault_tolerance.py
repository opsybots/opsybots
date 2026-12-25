# SPDX-License-Identifier: Apache-2.0
import json

import pytest


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _FakeSQS:
    def __init__(self, urls, attrs):
        # urls: either a flat list of queue urls (one page) or a list of pages of urls
        if urls and isinstance(urls[0], list):
            self._pages = urls
        else:
            self._pages = [urls]
        self._attrs = attrs  # dict url -> attributes dict

    def get_paginator(self, name):
        assert name == "list_queues"
        return _FakePaginator([{"QueueUrls": p} for p in self._pages])

    def get_queue_attributes(self, QueueUrl, AttributeNames):
        return {"Attributes": self._attrs.get(QueueUrl, {})}


def test_sqs_without_dlq_is_medium():
    from reliability_scanner.scanners import scan_sqs_dlq

    sqs = _FakeSQS(["https://q/orders"], {"https://q/orders": {}})
    findings = scan_sqs_dlq("us-east-1", sqs)
    assert len(findings) == 1 and findings[0].severity == "medium"
    assert findings[0].resource.ids == ["orders"]


def test_sqs_with_redrive_is_empty():
    from reliability_scanner.scanners import scan_sqs_dlq

    sqs = _FakeSQS(
        ["https://q/orders"], {"https://q/orders": {"RedrivePolicy": '{"deadLetterTargetArn":"x"}'}}
    )
    assert scan_sqs_dlq("us-east-1", sqs) == []


def test_sqs_dlq_named_queue_is_skipped():
    from reliability_scanner.scanners import scan_sqs_dlq

    sqs = _FakeSQS(["https://q/orders-dlq"], {"https://q/orders-dlq": {}})
    assert scan_sqs_dlq("us-east-1", sqs) == []


def test_sqs_no_redrive_on_second_page_is_flagged():
    # A queue with no redrive policy that only shows up on page two of list_queues must still
    # be evaluated and reported, not silently dropped by reading page one only.
    from reliability_scanner.scanners import scan_sqs_dlq

    sqs = _FakeSQS(
        [["https://q/healthy"], ["https://q/orders"]],
        {
            "https://q/healthy": {"RedrivePolicy": '{"deadLetterTargetArn":"x"}'},
            "https://q/orders": {},
        },
    )
    findings = scan_sqs_dlq("us-east-1", sqs)
    assert len(findings) == 1 and findings[0].resource.ids == ["orders"]


def _policy(*principals: str) -> str:
    """A resource policy granting lambda:InvokeFunction to each service principal."""
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": f"s{i}",
                    "Effect": "Allow",
                    "Principal": {"Service": p},
                    "Action": "lambda:InvokeFunction",
                }
                for i, p in enumerate(principals)
            ],
        }
    )


class _FakeLambda:
    def __init__(self, functions, invoke_configs, policies=None):
        self._fns = functions
        self._configs = invoke_configs  # dict name -> event-invoke-config dict (or raises)
        # dict name -> policy JSON, or an error code string to raise. A name that is absent
        # raises ResourceNotFoundException, which is what AWS returns for a function with no
        # resource policy at all (39 of 68 in a live account, so it is the common case, not an edge).
        self._policies = policies or {}

    def get_paginator(self, name):
        assert name == "list_functions"
        return _FakePaginator([{"Functions": self._fns}])

    def get_function_event_invoke_config(self, FunctionName):
        from botocore.exceptions import ClientError

        cfg = self._configs.get(FunctionName)
        if cfg is None:
            raise ClientError(
                {"Error": {"Code": "ResourceNotFoundException"}}, "GetFunctionEventInvokeConfig"
            )
        return cfg

    def get_policy(self, FunctionName):
        from botocore.exceptions import ClientError

        entry = self._policies.get(FunctionName)
        if entry is None:
            raise ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "GetPolicy")
        if not entry.startswith("{"):
            raise ClientError({"Error": {"Code": entry}}, "GetPolicy")
        return {"Policy": entry}


def test_lambda_without_dlq_or_destination_is_low():
    from reliability_scanner.scanners import scan_lambda_dlq

    lam = _FakeLambda([{"FunctionName": "worker"}], {})  # no DeadLetterConfig, no invoke config
    findings = scan_lambda_dlq("us-east-1", lam)
    # No resource policy, so the scanner cannot confirm the function is async-invoked and the
    # check may not apply at all. Flagged, at the cautious base.
    assert len(findings) == 1 and findings[0].severity == "low"
    assert findings[0].resource.ids == ["worker"]
    assert findings[0].evidence.raw == [{"function": "worker", "async_invokers": []}]


def test_a_confirmed_async_invoker_escalates():
    from reliability_scanner.scanners import scan_lambda_dlq

    lam = _FakeLambda(
        [{"FunctionName": "worker"}],
        {},
        {"worker": _policy("events.amazonaws.com")},
    )
    findings = scan_lambda_dlq("us-east-1", lam)
    # EventBridge invokes asynchronously, so this function really is dropping failed events.
    assert len(findings) == 1 and findings[0].severity == "medium"
    assert findings[0].evidence.raw == [
        {"function": "worker", "async_invokers": ["events.amazonaws.com"]}
    ]
    assert "1 confirmed async-invoked" in findings[0].title


def test_a_synchronous_invoker_is_not_confirmation():
    from reliability_scanner.scanners import scan_lambda_dlq

    # API Gateway, Cognito and Lex all invoke synchronously, so failure handling cannot apply.
    # All three appear in real accounts, which is why naming a sync principal in the async set
    # would inflate real findings rather than just being untidy.
    lam = _FakeLambda(
        [{"FunctionName": "api"}],
        {},
        {"api": _policy("apigateway.amazonaws.com", "cognito-idp.amazonaws.com")},
    )
    findings = scan_lambda_dlq("us-east-1", lam)
    assert len(findings) == 1 and findings[0].severity == "low"
    assert findings[0].evidence.raw == [{"function": "api", "async_invokers": []}]


def test_an_aws_principal_is_not_confirmation():
    from reliability_scanner.scanners import scan_lambda_dlq

    # A role or account principal says nothing about invocation type: the same role can call
    # Invoke with RequestResponse or with Event. Counting it would turn "somebody may invoke
    # this" into "this is async-invoked".
    policy = json.dumps(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:role/caller"},
                    "Action": "lambda:InvokeFunction",
                }
            ]
        }
    )
    lam = _FakeLambda([{"FunctionName": "worker"}], {}, {"worker": policy})
    findings = scan_lambda_dlq("us-east-1", lam)
    assert len(findings) == 1 and findings[0].severity == "low"


def test_a_denied_get_policy_fails_soft():
    from reliability_scanner.scanners import scan_lambda_dlq

    # A customer whose CloudFormation stack predates the lambda:GetPolicy grant. The finding must
    # survive at its pre-#322 severity rather than the scanner dying and reporting zero findings
    # for every other check in the run.
    from opsybots_agents.refusals import capture_refusals

    lam = _FakeLambda([{"FunctionName": "worker"}], {}, {"worker": "AccessDeniedException"})
    with capture_refusals() as rec:
        findings = scan_lambda_dlq("us-east-1", lam)
    assert len(findings) == 1 and findings[0].severity == "low"
    assert findings[0].resource.ids == ["worker"]
    assert rec == {"lambda:GetPolicy": 1}


def test_a_denied_get_policy_among_readable_ones_records_only_the_denied():
    from opsybots_agents.refusals import capture_refusals
    from reliability_scanner.scanners import scan_lambda_dlq

    lam = _FakeLambda(
        [{"FunctionName": "a"}, {"FunctionName": "b"}],
        {},
        {"a": "AccessDeniedException", "b": json.dumps({"Statement": []})},
    )
    with capture_refusals() as rec:
        findings = scan_lambda_dlq("us-east-1", lam)
    assert len(findings) == 1 and set(findings[0].resource.ids) == {"a", "b"}
    assert rec == {"lambda:GetPolicy": 1}


def test_a_function_with_no_policy_records_no_refusal():
    from opsybots_agents.refusals import capture_refusals
    from reliability_scanner.scanners import scan_lambda_dlq

    lam = _FakeLambda([{"FunctionName": "worker"}], {}, {})
    with capture_refusals() as rec:
        scan_lambda_dlq("us-east-1", lam)
    assert rec == {}


def test_a_real_api_failure_still_raises():
    from botocore.exceptions import ClientError

    from reliability_scanner.scanners import scan_lambda_dlq

    # The other half of failing soft: throttling is NOT a permission gap, and swallowing it would
    # silently classify every function as unknown while looking like a healthy run.
    lam = _FakeLambda([{"FunctionName": "worker"}], {}, {"worker": "ThrottlingException"})
    with pytest.raises(ClientError):
        scan_lambda_dlq("us-east-1", lam)


def test_only_confirmed_functions_drive_severity():
    from reliability_scanner.scanners import scan_lambda_dlq

    # 5 flagged, 1 confirmed. The count that matters is 1: before #322 this drafted `low` at any
    # size, and drafting off the flagged count instead would let a big pile of unknowns
    # manufacture a severity.
    fns = [{"FunctionName": f"f{i}"} for i in range(5)]
    lam = _FakeLambda(fns, {}, {"f3": _policy("s3.amazonaws.com")})
    findings = scan_lambda_dlq("us-east-1", lam)
    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert len(findings[0].resource.ids) == 5  # every function still listed for triage
    assert "5 Lambda function(s)" in findings[0].title
    assert "1 confirmed async-invoked" in findings[0].title


def test_ses_is_not_treated_as_a_confirmed_async_invoker():
    """An SES receipt rule's LambdaAction can be RequestResponse, and the resource policy does
    not say which. A RequestResponse failure returns synchronously to the caller and never
    reaches a DLQ or an on-failure destination, so confirming SES asserted a gap that the
    recommendation cannot fix, and it set acute=True, lifting the finding off its low base.
    Removed for the same reason apigateway, elasticloadbalancing, cognito-idp and lexv2 are
    deliberately absent."""
    from reliability_scanner.scanners import scan_lambda_dlq

    lam = _FakeLambda(
        [{"FunctionName": "mail-hook"}], {}, {"mail-hook": _policy("ses.amazonaws.com")}
    )
    findings = scan_lambda_dlq("us-east-1", lam)
    assert len(findings) == 1
    assert findings[0].severity == "low"
    assert findings[0].evidence.raw == [{"function": "mail-hook", "async_invokers": []}]


def test_a_genuinely_async_invoker_beside_ses_still_confirms():
    """The negative control: removing SES must not weaken confirmation for a function that is
    also invoked by a service with no synchronous mode at all."""
    from reliability_scanner.scanners import scan_lambda_dlq

    lam = _FakeLambda(
        [{"FunctionName": "worker"}],
        {},
        {"worker": _policy("ses.amazonaws.com", "sns.amazonaws.com")},
    )
    findings = scan_lambda_dlq("us-east-1", lam)
    assert findings[0].severity == "medium"
    assert findings[0].evidence.raw == [
        {"function": "worker", "async_invokers": ["sns.amazonaws.com"]}
    ]


def test_lambda_with_deadletterconfig_is_empty():
    from reliability_scanner.scanners import scan_lambda_dlq

    lam = _FakeLambda(
        [{"FunctionName": "worker", "DeadLetterConfig": {"TargetArn": "arn:sns"}}], {}
    )
    assert scan_lambda_dlq("us-east-1", lam) == []


def test_lambda_with_onfailure_destination_is_empty():
    from reliability_scanner.scanners import scan_lambda_dlq

    lam = _FakeLambda(
        [{"FunctionName": "worker"}],
        {"worker": {"DestinationConfig": {"OnFailure": {"Destination": "arn:sqs"}}}},
    )
    assert scan_lambda_dlq("us-east-1", lam) == []


def test_lambda_access_denied_propagates():
    import pytest
    from botocore.exceptions import ClientError
    from reliability_scanner.scanners import scan_lambda_dlq

    class _DenyLambda:
        def get_paginator(self, name):
            assert name == "list_functions"
            return _FakePaginator([{"Functions": [{"FunctionName": "worker"}]}])

        def get_function_event_invoke_config(self, FunctionName):
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException"}}, "GetFunctionEventInvokeConfig"
            )

    with pytest.raises(ClientError):
        scan_lambda_dlq("us-east-1", _DenyLambda())


# --- OpsyBots' own functions are reported as its own -------------------------------------------


def _own():
    from opsybots_agents.own_resources import OwnResources

    return OwnResources("111122223333", "acme", "arn:aws:iam::111122223333:role/ops-dashboard")


def test_a_new_installs_own_functions_are_information_not_the_customers_gap():
    """An empty account's first scan said 15 of its functions drop failed events. All 15 were
    OpsyBots' own."""
    from reliability_scanner.scanners import scan_lambda_dlq

    names = ["acme-cost-watchdog", "ops-dashboard-jobs"]
    lam = _FakeLambda(
        [{"FunctionName": n} for n in names],
        {},
        {"acme-cost-watchdog": _policy("events.amazonaws.com")},
    )
    (finding,) = scan_lambda_dlq("us-east-1", lam, _own())
    assert finding.finding_id == "rel-lambda-no-failure-handling-opsybots-us-east-1"
    assert finding.severity == "info"
    assert finding.metadata["severity_ceiling"] == "info"
    assert (
        finding.title == "2 of OpsyBots' own Lambda functions have no failure handling in us-east-1"
    )
    assert finding.resource.ids == names
    assert finding.recommendation.action_type == "informational"


def test_the_customers_functions_are_counted_without_opsybots_own():
    from reliability_scanner.scanners import scan_lambda_dlq

    lam = _FakeLambda(
        [{"FunctionName": "acme-cost-watchdog"}, {"FunctionName": "worker"}],
        {},
        {"acme-cost-watchdog": _policy("events.amazonaws.com")},
    )
    by_id = {f.finding_id: f for f in scan_lambda_dlq("us-east-1", lam, _own())}
    theirs = by_id["rel-lambda-no-failure-handling-us-east-1"]
    assert theirs.resource.ids == ["worker"]
    # Its grade no longer rests on OpsyBots' confirmed schedule.
    assert theirs.severity == "low"
    assert theirs.title.startswith("1 Lambda function(s)")
    own = by_id["rel-lambda-no-failure-handling-opsybots-us-east-1"]
    assert own.title == "1 of OpsyBots' own Lambda functions has no failure handling in us-east-1"


def test_a_region_with_only_the_dashboard_is_not_told_about_scans():
    """The agents and the dashboard can be in different regions of one account."""
    from reliability_scanner.scanners import scan_lambda_dlq

    lam = _FakeLambda([{"FunctionName": "ops-dashboard-web"}], {})
    (finding,) = scan_lambda_dlq("us-east-1", lam, _own())
    text = finding.description + finding.recommendation.summary
    assert "scan" not in text and "agent" not in text
    assert "function's log" in text
