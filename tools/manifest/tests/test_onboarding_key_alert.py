# SPDX-License-Identifier: Apache-2.0
"""The agents template emails a scheduled deletion of its own findings key.

Scheduling FindingsKey for deletion makes every finding in the bucket unreadable once the waiting
period ends, and the agents cannot report it, because they can no longer encrypt. So the template
carries an EventBridge rule on the CloudTrail record of ScheduleKeyDeletion, scoped to that one key,
publishing a readable message to an SNS topic a person subscribes to (the dashboard template
subscribes its alarm email for its own account).

The pattern is checked here against sample events in the shape the KMS developer guide documents
for a ScheduleKeyDeletion record, with a matcher for the subset of EventBridge pattern syntax the
rule uses: exact values, nested objects, arrays of objects and `exists`."""

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools" / "manifest"))
from gen_footprint import load_cfn  # noqa: E402

TEXT = (REPO / "cloudformation" / "opsybots-onboarding.yaml").read_text()
TEMPLATE = load_cfn(TEXT)
R = TEMPLATE["Resources"]

TOPIC, POLICY, RULE = "FindingsKeyAlertTopic", "FindingsKeyAlertTopicPolicy", "FindingsKeyDeletionRule"

ACCOUNT = "111122223333"
KEY = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/1234abcd-12ab-34cd-56ef-1234567890ab"
OTHER_KEY = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/0987dcba-09ab-87cd-65ef-0987654321ba"
_MISSING = object()


def _event(name="ScheduleKeyDeletion", key=KEY, error=None, source="aws.kms") -> dict:
    """An EventBridge "AWS API Call via CloudTrail" event in the documented ScheduleKeyDeletion shape."""
    detail = {
        "eventVersion": "1.08",
        "userIdentity": {"type": "IAMUser", "arn": f"arn:aws:iam::{ACCOUNT}:user/Alice", "accountId": ACCOUNT},
        "eventTime": "2026-03-23T18:58:30Z",
        "eventSource": "kms.amazonaws.com",
        "eventName": name,
        "awsRegion": "us-east-1",
        "requestParameters": {"pendingWindowInDays": 7, "keyId": key.rsplit("/", 1)[1]},
        "responseElements": {"keyId": key, "keyState": "PendingDeletion", "deletionDate": "Mar 30, 2026 18:58:30 PM"},
        "readOnly": False,
        "resources": [{"accountId": ACCOUNT, "type": "AWS::KMS::Key", "ARN": key}],
        "eventType": "AwsApiCall",
        "managementEvent": True,
    }
    if error:
        detail["errorCode"] = error
        detail["responseElements"] = None
    return {
        "version": "0",
        "source": source,
        "account": ACCOUNT,
        "time": "2026-03-23T18:58:30Z",
        "region": "us-east-1",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": detail,
    }


def _value_matches(value, rule) -> bool:
    if isinstance(rule, dict):
        assert set(rule) == {"exists"}, f"the matcher does not model {rule}"
        return (value is not _MISSING) == rule["exists"]
    return value is not _MISSING and value == rule


def matches(pattern: dict, event) -> bool:
    if not isinstance(event, dict):
        return False
    for key, rule in pattern.items():
        value = event.get(key, _MISSING)
        if isinstance(rule, dict):
            # A nested pattern matches an object, or any object in an array of them.
            candidates = value if isinstance(value, list) else [value]
            if not any(matches(rule, c) for c in candidates):
                return False
            continue
        values = value if isinstance(value, list) else [value]
        if not any(_value_matches(v, r) for v in values for r in rule):
            return False
    return True


def _pattern(key_arn: str = KEY) -> dict:
    """The rule's pattern, with `!GetAtt FindingsKey.Arn` resolved to `key_arn`."""
    pattern = R[RULE]["Properties"]["EventPattern"]
    resources = pattern["detail"]["resources"]
    assert resources == {"ARN": [{"Fn::GetAtt": "FindingsKey.Arn"}]}
    return {**pattern, "detail": {**pattern["detail"], "resources": {"ARN": [key_arn]}}}


def _path(event: dict, path: str):
    node = event
    for part in path.removeprefix("$.").split("."):
        if not isinstance(node, dict) or part not in node:
            return _MISSING
        node = node[part]
    return node


def test_the_alert_is_part_of_every_stack_and_named_under_the_prefix():
    for name in (TOPIC, POLICY, RULE):
        assert "Condition" not in R[name], name
    assert R[TOPIC]["Type"] == "AWS::SNS::Topic"
    assert R[TOPIC]["Properties"] == {
        "TopicName": {"Fn::Sub": "${ResourcePrefix}-findings-key-alerts"},
        "DisplayName": "OpsyBots alerts",
    }
    # Explicitly named, under the prefix: the canary's CI role manages only rules named that way.
    assert R[RULE]["Type"] == "AWS::Events::Rule"
    assert R[RULE]["Properties"]["Name"] == {"Fn::Sub": "${ResourcePrefix}-findings-key-deletion"}
    assert R[RULE]["Properties"]["State"] == "ENABLED"
    assert TEMPLATE["Outputs"]["FindingsKeyAlertTopicArn"]["Value"] == {"Ref": TOPIC}


def test_the_topic_is_unencrypted_because_the_key_it_warns_about_cannot_encrypt_it():
    # EventBridge cannot publish to a topic under the AWS-managed SNS key, and FindingsKey is the key
    # being deleted, so the topic carries no KmsMasterKeyId at all.
    assert "KmsMasterKeyId" not in R[TOPIC]["Properties"]


def test_only_this_rule_may_publish_to_the_topic():
    policy = R[POLICY]["Properties"]
    assert policy["Topics"] == [{"Ref": TOPIC}]
    [statement] = policy["PolicyDocument"]["Statement"]
    assert statement["Effect"] == "Allow"
    assert statement["Principal"] == {"Service": "events.amazonaws.com"}
    assert statement["Action"] == "sns:Publish"
    assert statement["Resource"] == {"Ref": TOPIC}
    assert statement["Condition"] == {"ArnEquals": {"aws:SourceArn": {"Fn::GetAtt": f"{RULE}.Arn"}}}


def test_the_rule_sends_only_to_the_topic():
    [target] = R[RULE]["Properties"]["Targets"]
    assert target["Arn"] == {"Ref": TOPIC}
    assert set(target) == {"Id", "Arn", "InputTransformer"}


def test_the_pattern_matches_a_scheduled_deletion_of_this_key():
    assert matches(_pattern(), _event())


def test_the_pattern_ignores_other_keys_other_calls_and_refused_calls():
    assert not matches(_pattern(), _event(key=OTHER_KEY))
    for name in ("CancelKeyDeletion", "DisableKey", "PutKeyPolicy", "ScheduleKeyDeletionX"):
        assert not matches(_pattern(), _event(name=name)), name
    # A refused call schedules nothing, so it would announce a deletion that is not happening.
    assert not matches(_pattern(), _event(error="AccessDenied"))
    assert not matches(_pattern(), _event(source="aws.s3"))


def test_every_value_in_the_message_comes_from_the_event():
    transformer = R[RULE]["Properties"]["Targets"][0]["InputTransformer"]
    paths = transformer["InputPathsMap"]
    for name, path in paths.items():
        value = _path(_event(), path)
        assert value is not _MISSING and value not in (None, ""), (name, path)
    assert _path(_event(), paths["key"]) == KEY
    template = transformer["InputTemplate"]
    # A quoted string, so SNS mails it as text rather than as a JSON document.
    assert template.startswith('"') and template.endswith('"') and template.count('"') == 2
    assert set(re.findall(r"<(\w+)>", template)) == set(paths)
    assert "cancel-key-deletion" in template and "enable-key" in template


def test_no_dash_in_what_the_alert_says():
    text = " ".join(
        str(v)
        for v in (
            R[RULE]["Properties"]["Description"],
            R[RULE]["Properties"]["Targets"][0]["InputTransformer"]["InputTemplate"],
            TEMPLATE["Outputs"]["FindingsKeyAlertTopicArn"]["Description"],
        )
    )
    assert "—" not in text and "–" not in text
