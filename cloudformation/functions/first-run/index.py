# SPDX-License-Identifier: Apache-2.0
"""Runs an agent once when its <Agent>FirstRun resource is created, so the first findings arrive in
minutes rather than at the first scheduled run. That resource is created with the stack, and by an
update that switches its agent on.

CloudFormation sends this handler an Update only when one of the resource's properties changes, and
both of them (ServiceToken and TargetFunctionArn) are function ARNs that a new release's code does not
change, so an ordinary update, a move to a new release included, starts no run. The handler invokes on
Update too, for the rare update that does change one.

A custom resource handler for the agents template's <Agent>FirstRun resources. It answers
CloudFormation itself, because the python3.12 runtime has no cfnresponse module. Best effort: any
failure is logged and it always answers SUCCESS, so onboarding never blocks on it.
"""

import json
import urllib.request

import boto3


def _respond(event, context, status):
    body = json.dumps({
        "Status": status,
        "Reason": "see CloudWatch log stream " + context.log_stream_name,
        "PhysicalResourceId": event.get("PhysicalResourceId") or context.log_stream_name,
        "StackId": event["StackId"],
        "RequestId": event["RequestId"],
        "LogicalResourceId": event["LogicalResourceId"],
        "Data": {},
    }).encode("utf-8")
    req = urllib.request.Request(
        event["ResponseURL"], data=body, method="PUT",
        headers={"content-type": "", "content-length": str(len(body))})
    urllib.request.urlopen(req)


def handler(event, context):
    # Asynchronously invoke the target agent once on Create, and on an Update (see the docstring for
    # when CloudFormation sends one).
    if event["RequestType"] in ("Create", "Update"):
        try:
            boto3.client("lambda").invoke(
                FunctionName=event["ResourceProperties"]["TargetFunctionArn"],
                InvocationType="Event")
        except Exception as e:
            print("kickoff failed (non-fatal):", e)
    try:
        _respond(event, context, "SUCCESS")
    except Exception as e:
        print("cfn response failed:", e)
