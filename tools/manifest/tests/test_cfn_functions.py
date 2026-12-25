# SPDX-License-Identifier: Apache-2.0
"""The agents template's own Lambda functions (cloudformation/functions), run against fakes: no AWS,
no network (customer-edition install package spec 4.5). Each answers CloudFormation itself, because the
python3.12 runtime has no cfnresponse module, and each is best effort: it always answers SUCCESS."""

import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
FUNCTIONS = REPO / "cloudformation" / "functions"
# The release signing token leaves 17 characters for a function's directory name (release engineering
# spec 11.5 item 5, tools/release/publish.py signing_token), but the canary's is tighter: its token is
# <version>-function-<name>-<16 hex> (tools/release/canary_sign.py canary_token), which at a version
# like v10.10.10-main.abc1234 is 49 characters plus the name against a limit of 64, so 15 for the name.
# The tighter bound governs, so a name that fits it fits both tracks.
MAX_NAME = 15


class Context:
    log_stream_name = "2026/10/13/[$LATEST]abc"


def event(kind: str, **props) -> dict:
    return {
        "RequestType": kind,
        "ResponseURL": "https://cfn-response.example.invalid/x?sig=1",
        "StackId": "arn:aws:cloudformation:us-east-1:111122223333:stack/s/1",
        "RequestId": "r-1",
        "LogicalResourceId": "Logical",
        "ResourceProperties": {"ServiceToken": "arn:x", **props},
    }


@pytest.fixture
def load(monkeypatch):
    """Import a function's index.py with a fake boto3 and a recording urlopen, writing no bytecode next
    to it: the build zips each directory as it is, so a __pycache__ there would ship."""
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    responses: list = []

    def urlopen(req):
        responses.append({"url": req.full_url, "method": req.get_method(), "headers": dict(req.header_items()), "body": json.loads(req.data)})

    monkeypatch.setattr("urllib.request.urlopen", urlopen)

    def _load(name: str, boto3):
        monkeypatch.setitem(sys.modules, "boto3", boto3)
        spec = importlib.util.spec_from_file_location(f"cfn_function_{name.replace('-', '_')}", FUNCTIONS / name / "index.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module, responses

    return _load


class FakeVersions:
    def __init__(self, fail=False):
        self.deleted = 0
        self.fail = fail

    def delete(self):
        if self.fail:
            raise RuntimeError("AccessDenied")
        self.deleted += 1


def fake_s3(versions: FakeVersions, buckets: list):
    class Bucket:
        def __init__(self, name):
            buckets.append(name)
            self.object_versions = versions

    return types.SimpleNamespace(resource=lambda service: types.SimpleNamespace(Bucket=Bucket))


def fake_lambda(calls: list, fail=False):
    class Client:
        def invoke(self, **kw):
            if fail:
                raise RuntimeError("TooManyRequestsException")
            calls.append(kw)

    return types.SimpleNamespace(client=lambda service: Client())


def test_each_function_directory_holds_only_its_handler():
    dirs = sorted(p for p in FUNCTIONS.iterdir() if p.is_dir() and not p.name.startswith("."))
    assert [d.name for d in dirs] == ["empty-bucket", "first-run"]
    for d in dirs:
        assert sorted(p.name for p in d.iterdir()) == ["index.py"], f"{d.name} would zip more than its handler"
        assert len(d.name) <= MAX_NAME
        assert (d / "index.py").read_text().startswith("# SPDX-License-Identifier: Apache-2.0\n")


def test_empty_bucket_empties_every_version_on_delete_and_answers(load):
    versions, buckets = FakeVersions(), []
    mod, responses = load("empty-bucket", fake_s3(versions, buckets))
    mod.handler(event("Delete", BucketName="acme-agent-findings"), Context())
    assert buckets == ["acme-agent-findings"] and versions.deleted == 1
    [r] = responses
    assert r["method"] == "PUT" and r["url"].startswith("https://cfn-response.example.invalid/")
    # The pre-signed URL is signed with an empty Content-Type, so that is what must be sent.
    assert r["headers"].get("Content-type") == ""
    assert r["body"]["Status"] == "SUCCESS"
    assert r["body"]["PhysicalResourceId"] == Context.log_stream_name
    assert {k: r["body"][k] for k in ("StackId", "RequestId", "LogicalResourceId")} == {
        "StackId": "arn:aws:cloudformation:us-east-1:111122223333:stack/s/1", "RequestId": "r-1", "LogicalResourceId": "Logical"}


@pytest.mark.parametrize("kind", ["Create", "Update"])
def test_empty_bucket_touches_nothing_on_create_or_update(load, kind):
    versions, buckets = FakeVersions(), []
    mod, responses = load("empty-bucket", fake_s3(versions, buckets))
    mod.handler(event(kind, BucketName="acme-agent-findings"), Context())
    assert buckets == [] and versions.deleted == 0
    assert [r["body"]["Status"] for r in responses] == ["SUCCESS"]


def test_empty_bucket_still_answers_success_when_the_empty_fails(load):
    mod, responses = load("empty-bucket", fake_s3(FakeVersions(fail=True), []))
    mod.handler(event("Delete", BucketName="acme-agent-findings"), Context())
    assert [r["body"]["Status"] for r in responses] == ["SUCCESS"]


def test_empty_bucket_keeps_an_existing_physical_id(load):
    mod, responses = load("empty-bucket", fake_s3(FakeVersions(), []))
    mod.handler({**event("Delete", BucketName="b"), "PhysicalResourceId": "kept"}, Context())
    assert responses[0]["body"]["PhysicalResourceId"] == "kept"


@pytest.mark.parametrize("kind", ["Create", "Update"])
def test_first_run_invokes_its_agent_once_asynchronously(load, kind):
    calls = []
    mod, responses = load("first-run", fake_lambda(calls))
    target = "arn:aws:lambda:us-east-1:111122223333:function:acme-cost-watchdog"
    mod.handler(event(kind, TargetFunctionArn=target), Context())
    assert calls == [{"FunctionName": target, "InvocationType": "Event"}]
    assert [r["body"]["Status"] for r in responses] == ["SUCCESS"]


def test_first_run_does_nothing_on_delete(load):
    calls = []
    mod, responses = load("first-run", fake_lambda(calls))
    mod.handler(event("Delete", TargetFunctionArn="arn:x"), Context())
    assert calls == [] and [r["body"]["Status"] for r in responses] == ["SUCCESS"]


def test_first_run_still_answers_success_when_the_invoke_fails(load):
    mod, responses = load("first-run", fake_lambda([], fail=True))
    mod.handler(event("Create", TargetFunctionArn="arn:x"), Context())
    assert [r["body"]["Status"] for r in responses] == ["SUCCESS"]
