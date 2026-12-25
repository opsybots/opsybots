# SPDX-License-Identifier: Apache-2.0
"""Empties the findings bucket when the stack is deleted, so CloudFormation can delete it.

A custom resource handler for the agents template's EmptyFindingsBucket. It answers CloudFormation
itself, because the python3.12 runtime has no cfnresponse module (importing it crashes the handler,
so CloudFormation never gets a response). Best effort: it always answers SUCCESS, so a failed empty
never strands a stack deletion.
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
    # On stack delete, empty the findings bucket (all object versions) so CloudFormation can delete it.
    if event["RequestType"] == "Delete":
        try:
            bucket = event["ResourceProperties"]["BucketName"]
            boto3.resource("s3").Bucket(bucket).object_versions.delete()
        except Exception as e:
            print("empty-bucket failed (non-fatal):", e)
    try:
        _respond(event, context, "SUCCESS")
    except Exception as e:
        print("cfn response failed:", e)
