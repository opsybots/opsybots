# SPDX-License-Identifier: BUSL-1.1
"""Runs each enabled agent once when the stack is created or updated, so the first findings arrive in
minutes rather than at the first scheduled run.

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
    # Asynchronously invoke the target agent once on create and update.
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
