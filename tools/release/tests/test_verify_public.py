# SPDX-License-Identifier: BUSL-1.1
import hashlib
import json
import ssl
import urllib.error

import pytest

import publish
import verify_public
from awscli import AwsError
from test_publish import builds, fake, leg  # noqa: F401  (builds is a fixture)

# A release it publishes names the dashboard zips' licence, which a public tree reads from a fixture file.
pytestmark = pytest.mark.usefixtures("example_dashboard_license")

BASE = "https://opsybots-artifacts-us-east-1.s3.us-east-1.amazonaws.com"


def h(b):
    return hashlib.sha256(b).hexdigest()


def site(**tamper):
    signed, unsigned, sbom, tmpl = b"signed", b"unsigned", b"{}", b"Parameters: {}\n"
    objects = {
        "agents/v0.36.0/cost-watchdog.zip": signed,
        "agents/v0.36.0/cost-watchdog.unsigned.zip": unsigned,
        "agents/v0.36.0/cost-watchdog.zip.sha256": f"{h(signed)}  cost-watchdog.zip\n".encode(),
        "agents/v0.36.0/cost-watchdog.zip.cdx.json": sbom,
        "agents/v0.36.0/cost-watchdog.zip.deps.txt": b"boto3==1.43.64\n",
        "agents/latest": b"v0.36.0\n",
        "cloudformation/v0.36.0/opsybots-onboarding.yaml": tmpl,
        "releases/index.json": json.dumps({"releases": [{"version": "v0.36.0"}]}).encode(),
    }
    rec = {
        "version": "v0.36.0", "bucket": "public",
        "artifacts": [
            {"name": "cost-watchdog", "kind": "agent", "key": "agents/v0.36.0/cost-watchdog.zip", "sha256": h(signed),
             "unsignedKey": "agents/v0.36.0/cost-watchdog.unsigned.zip", "unsignedSha256": h(unsigned),
             "signingJobId": "signing-job-1",
             "sbom": {"key": "agents/v0.36.0/cost-watchdog.zip.cdx.json", "sha256": h(sbom)}},
            {"name": "opsybots-onboarding.yaml", "kind": "template", "key": "cloudformation/v0.36.0/opsybots-onboarding.yaml", "sha256": h(tmpl), "unsignedSha256": h(tmpl)},
        ],
    }
    objects["releases/v0.36.0.json"] = json.dumps(rec).encode()
    objects.update(tamper)

    def get(url):
        key = url.removeprefix(BASE + "/")
        if key not in objects:
            raise OSError("HTTP Error 403: Forbidden")
        return objects[key]

    return get


def test_a_good_release_verifies():
    assert verify_public.verify_region(site(), BASE, "v0.36.0") == []


def test_a_replaced_object_fails():
    got = verify_public.verify_region(site(**{"agents/v0.36.0/cost-watchdog.zip": b"other"}), BASE, "v0.36.0")
    assert any("agent hash" in p for p in got)


def test_a_missing_object_fails():
    get = site()
    objects_missing = lambda url: (_ for _ in ()).throw(OSError("HTTP Error 403: Forbidden")) if url.endswith("unsigned.zip") else get(url)
    got = verify_public.verify_region(objects_missing, BASE, "v0.36.0")
    assert any("unsigned.zip: HTTP Error 403" in p for p in got)


def test_a_missing_record_fails_without_guessing():
    got = verify_public.verify_region(site(), BASE, "v0.37.0")
    assert got and "cannot read the record" in got[0]


def good_record():
    return json.loads(site()(f"{BASE}/releases/v0.36.0.json"))


def record_site(mutate):
    """site() with its record changed by `mutate`, which edits the dict in place."""
    rec = good_record()
    mutate(rec)
    return site(**{"releases/v0.36.0.json": json.dumps(rec).encode()})


def regional(sites):
    """A `get` that serves each region's site at that region's own public HTTPS root."""

    def get(url):
        for region, one in sites.items():
            root = f"https://opsybots-artifacts-{region}.s3.{region}.amazonaws.com"
            if url.startswith(root + "/"):
                return one(BASE + url[len(root):])
        raise OSError("HTTP Error 403: Forbidden")

    return get


def served(aws, region="us-east-1"):
    """A `get` over the fake's public bucket, answering as S3's public HTTPS root does."""
    bucket = f"opsybots-artifacts-{region}"
    root = f"https://{bucket}.s3.{region}.amazonaws.com/"

    def get(url):
        if not url.startswith(root):
            raise OSError("HTTP Error 403: Forbidden")
        try:
            return aws.body(bucket, url[len(root):])
        except AwsError:
            raise OSError("HTTP Error 403: Forbidden") from None

    return get


# Tampered objects: each published object is checked against the record's hash.


def test_a_wrong_sidecar_fails_and_shows_what_it_said():
    got = verify_public.verify_region(site(**{"agents/v0.36.0/cost-watchdog.zip.sha256": b"deadbeef  cost-watchdog.zip\n"}), BASE, "v0.36.0")
    assert any("does not name the signed zip's hash" in p and repr("deadbeef  cost-watchdog.zip\n") in p for p in got)


def test_a_replaced_sbom_fails():
    got = verify_public.verify_region(site(**{"agents/v0.36.0/cost-watchdog.zip.cdx.json": b'{"tampered": true}'}), BASE, "v0.36.0")
    assert any("SBOM hash" in p for p in got)


def test_a_replaced_unsigned_zip_fails():
    got = verify_public.verify_region(site(**{"agents/v0.36.0/cost-watchdog.unsigned.zip": b"other"}), BASE, "v0.36.0")
    assert any("unsigned zip hash" in p for p in got)


def test_a_replaced_template_fails():
    got = verify_public.verify_region(site(**{"cloudformation/v0.36.0/opsybots-onboarding.yaml": b"Parameters: {x: 1}\n"}), BASE, "v0.36.0")
    assert any("template hash" in p for p in got)


def test_an_index_without_the_version_fails():
    got = verify_public.verify_region(site(**{"releases/index.json": json.dumps({"releases": []}).encode()}), BASE, "v0.36.0")
    assert any("does not list v0.36.0" in p for p in got)


def test_a_private_record_fails():
    got = verify_public.verify_region(record_site(lambda rec: rec.update(bucket="private")), BASE, "v0.36.0")
    assert any("the record says bucket private" in p for p in got)


# Fail-open cases: a record that is empty, partial, of another release or malformed is a problem.


def test_an_empty_artifact_list_fails():
    got = verify_public.verify_region(record_site(lambda rec: rec.update(artifacts=[])), BASE, "v0.36.0")
    assert any("lists no artifacts" in p for p in got)


def test_a_record_without_artifacts_fails():
    got = verify_public.verify_region(record_site(lambda rec: rec.pop("artifacts")), BASE, "v0.36.0")
    assert any("lists no artifacts" in p for p in got)


@pytest.mark.parametrize("arts", ["junk", {"name": "cost-watchdog", "kind": "agent"}])
def test_a_record_whose_artifacts_are_not_a_list_fails(arts):
    got = verify_public.verify_region(record_site(lambda rec: rec.update(artifacts=arts)), BASE, "v0.36.0")
    assert any("lists no artifacts" in p for p in got)


def test_a_record_of_another_version_fails():
    got = verify_public.verify_region(record_site(lambda rec: rec.update(version="v0.35.0")), BASE, "v0.36.0")
    assert any("the record names 'v0.35.0', not v0.36.0" in p for p in got)


def test_a_record_without_a_version_fails():
    got = verify_public.verify_region(record_site(lambda rec: rec.pop("version")), BASE, "v0.36.0")
    assert any("the record names None, not v0.36.0" in p for p in got)


@pytest.mark.parametrize("field", ["unsignedKey", "sbom", "signingJobId"])
def test_a_signed_agent_without_its_signing_fields_fails(field):
    def drop(rec):
        del rec["artifacts"][0][field]  # artifacts[0] is cost-watchdog

    got = verify_public.verify_region(record_site(drop), BASE, "v0.36.0")
    assert any(f"signed artifact cost-watchdog lacks {field}" in p for p in got)


@pytest.mark.parametrize("bad", ["junk", {"name": "cost-watchdog", "kind": "agent"}])
def test_a_malformed_artifact_entry_is_a_problem_not_a_crash(bad):
    def swap(rec):
        rec["artifacts"][0] = bad

    got = verify_public.verify_region(record_site(swap), BASE, "v0.36.0")
    assert any("an artifact entry lacks" in p for p in got)


@pytest.mark.parametrize("bad", ["x", {"key": "agents/v0.36.0/cost-watchdog.zip.cdx.json"}])
def test_a_malformed_sbom_is_a_problem_not_a_crash(bad):
    def swap(rec):
        rec["artifacts"][0]["sbom"] = bad

    got = verify_public.verify_region(record_site(swap), BASE, "v0.36.0")
    assert any("has a malformed sbom" in p for p in got)


@pytest.mark.parametrize("index", [
    {"releases": [{"version": "v0.36.0"}, 7]},
    {"releases": [{"nope": 1}]},
    {"releases": "v0.36.0"},
    [{"version": "v0.36.0"}],
])
def test_a_malformed_index_is_a_problem_not_a_crash(index):
    got = verify_public.verify_region(site(**{"releases/index.json": json.dumps(index).encode()}), BASE, "v0.36.0")
    assert got and any("releases/index.json" in p for p in got)


@pytest.mark.parametrize("index", [[{"version": "v0.36.0"}], {"releases": "v0.36.0"}])
def test_an_index_without_a_releases_list_is_named(index):
    got = verify_public.verify_region(site(**{"releases/index.json": json.dumps(index).encode()}), BASE, "v0.36.0")
    assert any("is not an object with a releases list" in p for p in got)


def test_an_index_that_is_not_json_is_a_problem_not_a_crash():
    got = verify_public.verify_region(site(**{"releases/index.json": b"not json"}), BASE, "v0.36.0")
    assert got and "cannot read the record or the index" in got[0]


def test_a_record_that_is_a_json_list_is_a_problem_not_a_traceback():
    got = verify_public.verify_region(site(**{"releases/v0.36.0.json": b"[]"}), BASE, "v0.36.0")
    assert got == [f"{BASE}: the record is not a JSON object"]


# The deps sidecar and agents/latest.


def test_a_missing_deps_sidecar_is_reported():
    get = site()

    def no_deps(url):
        if url.endswith(".zip.deps.txt"):
            raise OSError("HTTP Error 403: Forbidden")
        return get(url)

    got = verify_public.verify_region(no_deps, BASE, "v0.36.0")
    assert got == [f"{BASE}/agents/v0.36.0/cost-watchdog.zip.deps.txt: HTTP Error 403: Forbidden"]


@pytest.mark.parametrize("latest", [b"v0.35.0\n", b"junk\n", b"v0.36.0\nv0.36.1\n"])
def test_a_stale_or_malformed_agents_latest_is_reported(latest):
    got = verify_public.verify_region(site(**{"agents/latest": latest}), BASE, "v0.36.0")
    assert any("agents/latest says" in p for p in got)


def test_an_agents_latest_that_is_missing_is_reported():
    get = site()

    def no_latest(url):
        if url.endswith("agents/latest"):
            raise OSError("HTTP Error 403: Forbidden")
        return get(url)

    got = verify_public.verify_region(no_latest, BASE, "v0.36.0")
    assert got == [f"{BASE}/agents/latest: HTTP Error 403: Forbidden"]


def test_agents_latest_is_compared_as_versions_not_as_text():
    # "v0.9.0" sorts after "v0.36.0" as text, so only a version comparison passes this.
    index = {"releases": [{"version": "v0.36.0"}, {"version": "v0.9.0"}]}
    got = verify_public.verify_region(site(**{"releases/index.json": json.dumps(index).encode()}), BASE, "v0.36.0")
    assert got == []


def test_agents_latest_must_name_the_highest_version_the_index_lists():
    index = {"releases": [{"version": "v0.36.0"}, {"version": "v0.37.0"}]}
    got = verify_public.verify_region(site(**{"releases/index.json": json.dumps(index).encode()}), BASE, "v0.36.0")
    assert any("agents/latest says 'v0.36.0'" in p for p in got)


# fetch: transient failures are retried, client errors are not.


class Resp:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return self.body


def scripted(monkeypatch, outcomes):
    """Patch urlopen to play `outcomes` in order: bytes are a body, an exception is raised. Returns the URLs asked for."""
    asked = []

    def urlopen(url, timeout=None):
        asked.append(url)
        outcome = outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return Resp(outcome)

    monkeypatch.setattr(verify_public.urllib.request, "urlopen", urlopen)
    return asked


URL = f"{BASE}/releases/index.json"


def test_fetch_retries_a_timeout_then_returns_the_body(monkeypatch):
    asked = scripted(monkeypatch, [TimeoutError("timed out"), TimeoutError("timed out"), b"body"])
    sleeps = []
    assert verify_public.fetch(URL, sleep=sleeps.append) == b"body"
    assert sleeps == [2, 4]
    assert len(asked) == 3


def test_fetch_gives_up_after_three_transient_failures(monkeypatch):
    asked = scripted(monkeypatch, [TimeoutError("a"), TimeoutError("b"), TimeoutError("c")])
    sleeps = []
    with pytest.raises(TimeoutError, match="^c$"):
        verify_public.fetch(URL, sleep=sleeps.append)
    assert sleeps == [2, 4]
    assert len(asked) == 3


@pytest.mark.parametrize("failure", [
    urllib.error.HTTPError(URL, 429, "Too Many Requests", None, None),
    urllib.error.HTTPError(URL, 500, "Internal Server Error", None, None),
    urllib.error.HTTPError(URL, 503, "Service Unavailable", None, None),
    urllib.error.URLError("connection refused"),
    ConnectionResetError("reset by peer"),
    ssl.SSLError("EOF occurred in violation of protocol"),
])
def test_fetch_retries_each_transient_kind(monkeypatch, failure):
    scripted(monkeypatch, [failure, b"body"])
    sleeps = []
    assert verify_public.fetch(URL, sleep=sleeps.append) == b"body"
    assert sleeps == [2]


@pytest.mark.parametrize(
    "failure",
    [
        # what urlopen raises: the certificate error wrapped in a URLError
        pytest.param(urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed")), id="wrapped"),
        pytest.param(ssl.SSLCertVerificationError(1, "certificate verify failed"), id="bare"),
    ],
)
def test_fetch_raises_a_certificate_failure_at_once(monkeypatch, failure):
    """A certificate that does not verify (no CA bundle, a wrong host) is not a glitch: no retry."""
    asked = scripted(monkeypatch, [failure, b"never"])
    sleeps = []
    with pytest.raises(type(failure)) as info:
        verify_public.fetch(URL, sleep=sleeps.append)
    assert info.value is failure
    assert len(asked) == 1
    assert sleeps == []


@pytest.mark.parametrize("code", [400, 403, 404])
def test_fetch_raises_a_client_error_at_once(monkeypatch, code):
    asked = scripted(monkeypatch, [urllib.error.HTTPError(URL, code, "refused", None, None), b"never"])
    sleeps = []
    with pytest.raises(urllib.error.HTTPError) as info:
        verify_public.fetch(URL, sleep=sleeps.append)
    assert info.value.code == code
    assert len(asked) == 1
    assert sleeps == []


# verify_release: the regions, the agent ids and the records agree.


def test_verify_release_passes_two_regions_that_agree():
    get = regional({"us-east-1": site(), "us-west-2": site()})
    assert verify_public.verify_release(get, ["us-east-1", "us-west-2"], "v0.36.0", ["cost-watchdog"], "opsybots-artifacts") == []


def test_verify_release_reports_regions_whose_records_disagree():
    other = record_site(lambda rec: rec.update(commit="d" * 40, region="us-west-2"))
    get = regional({"us-east-1": site(), "us-west-2": other})
    got = verify_public.verify_release(get, ["us-east-1", "us-west-2"], "v0.36.0", ["cost-watchdog"], "opsybots-artifacts")
    assert len(got) == 1 and "the us-west-2 record of v0.36.0 differs" in got[0]


def test_verify_release_reports_a_missing_agent_id():
    get = regional({"us-east-1": site()})
    got = verify_public.verify_release(get, ["us-east-1"], "v0.36.0", ["cost-watchdog", "iam-auditor"], "opsybots-artifacts")
    assert got == [f"{BASE}: the record has no agent artifact for ['iam-auditor']"]


def test_verify_release_refuses_an_empty_region_list():
    got = verify_public.verify_release(site(), [], "v0.36.0", ["cost-watchdog"], "opsybots-artifacts")
    assert got and "refusing" in got[0]


def test_verify_release_fetches_each_record_once():
    get = regional({"us-east-1": site(), "us-west-2": site()})
    asked = []

    def counting(url):
        asked.append(url)
        return get(url)

    assert verify_public.verify_release(counting, ["us-east-1", "us-west-2"], "v0.36.0", ["cost-watchdog"], "opsybots-artifacts") == []
    assert sum(u.endswith("/releases/v0.36.0.json") for u in asked) == 2


# A round trip: a leg publishes into the fake, and the public HTTPS root serves what it published.


def test_a_published_release_verifies_over_public_https(builds):
    aws = fake()
    publish.publish_leg(aws, leg(builds))
    assert verify_public.verify_region(served(aws), BASE, "v0.36.0") == []
    assert verify_public.verify_release(served(aws), ["us-east-1"], "v0.36.0", ["cost-watchdog", "iam-auditor"], "opsybots-artifacts") == []


def test_a_replaced_published_object_is_reported(builds):
    aws = fake()
    publish.publish_leg(aws, leg(builds))
    aws._put("opsybots-artifacts-us-east-1", "agents/v0.36.0/iam-auditor.zip", b"tampered")
    got = verify_public.verify_region(served(aws), BASE, "v0.36.0")
    assert any("iam-auditor" in p and "agent hash" in p for p in got)
