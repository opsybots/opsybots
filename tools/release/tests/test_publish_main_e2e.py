# SPDX-License-Identifier: BUSL-1.1
"""publish.main end to end, on fakes only (no network, no AWS, no GitHub): every home region's leg
runs through main() as release.yml runs it, from a preflight file and two downloaded builds, with the
real manifest and templates at HEAD and example signing profiles. Then verify_public.main reads what the legs
left as a customer would, and audit_signing.main audits every signature as the release run would,
and both are clean. One object changed after the publish is found."""

import base64
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

import audit_signing
import layout
import publish
import verify_public
from fake_aws import FakeAws
from zipwriter import write_zip

# The legs it runs name the dashboard zips' licence, which a public tree reads from a fixture file.
pytestmark = pytest.mark.usefixtures("example_dashboard_license")

REPO = Path(__file__).resolve().parents[3]
VERSION = "v0.36.0"
RUN_ID = 37254000000
PREFIX = "opsybots-artifacts"
PRIVATE = "release-signing-opsybots-private-releases"
NOTES = "---\nkind: feature\nadvisories: []\n---\nThe first release through release.yml.\n"
REGIONS = json.loads((REPO / "agents.manifest.json").read_text())["homeRegions"]
# The account the pinned profiles live in.
OWNER = "111122223333"
# The release profile the legs sign with, pinned per home region in the shape of the pinned-profiles file.
# Example versions stand in for the real ones, so this test reads no file that is not in the public tree.
RELEASE = {
    "profileName": "opsybots_release_1",
    "regions": {
        r: {"profileVersion": f"Pin{n}", "profileVersionArn": f"arn:aws:signer:{r}:{OWNER}:/signing-profiles/opsybots_release_1/Pin{n}"}
        for n, r in enumerate(REGIONS)
    },
}
ROLE_SESSION = f"arn:aws:sts::{OWNER}:assumed-role/opsybots-github-actions-release/gha-release"


def build(root: Path, target: str) -> tuple[Path, str]:
    """A build output directory holding exactly the files layout expects (the zips real ones), and the
    digest of its build manifest, as the build job reports it."""
    out = root / target
    for name in layout.expected_build_files(REPO)[target]:
        path = out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if name.endswith(".zip"):
            src = root / "_src" / target / name
            src.mkdir(parents=True)
            (src / "index.py").write_text(f"# {name}\n")
            write_zip(src, path)
        else:
            path.write_text("{}\n")
    return out, layout.write_build_manifest(target, out, REPO)


class FakeGitHub:
    """The reads audit_signing.main makes, answered as GitHub would while the release run is going: at
    verify-signing every publish leg has succeeded (it needs them all), and the run's commit names the
    version it released (preflight read the version from that commit's agents.manifest.json; this
    test's own HEAD may name another, so the fake answers with the release's)."""

    def __init__(self, head: str):
        self.head = head

    def __call__(self, repository: str, token: str) -> "FakeGitHub":  # audit_signing.main's make_gh
        return self

    def get(self, path, params=None):
        if path == "/repos/{repo}/git/ref/heads/main":
            return {"object": {"type": "commit", "sha": "a" * 40}}
        if path == f"/repos/{{repo}}/contents/{audit_signing.EXCEPTIONS_PATH}":
            return {"encoding": "base64", "content": base64.b64encode(b'{"schema": 1, "exceptions": []}').decode()}
        if path == f"/repos/{{repo}}/contents/{audit_signing.VOUCHED_PATH}":
            return {"encoding": "base64", "content": base64.b64encode(b'{"schema": 1, "runs": []}').decode()}
        if path == f"/repos/{{repo}}/contents/{audit_signing.MANIFEST_PATH}" and params == {"ref": self.head}:
            manifest = {**json.loads((REPO / "agents.manifest.json").read_text()), "artifactVersion": VERSION}
            return {"encoding": "base64", "content": base64.b64encode(json.dumps(manifest).encode()).decode()}
        if path == f"/repos/{{repo}}/actions/runs/{RUN_ID}":
            return {
                "id": RUN_ID, "path": ".github/workflows/release.yml", "event": "workflow_dispatch", "head_branch": "main",
                "head_sha": self.head, "actor": {"id": 1034048, "login": "example-owner"}, "triggering_actor": {"id": 1034048},
                "status": "in_progress", "conclusion": None,
            }
        raise AssertionError(f"an unexpected GitHub read: {path} {params}")

    def paged(self, path, key=None, params=None, limit=20):
        assert (path, key, params) == (f"/repos/{{repo}}/actions/runs/{RUN_ID}/jobs", "jobs", {"filter": "all"}), (path, key, params)
        done = ["preflight", "build-agents", "build-dashboard", *(f"publish ({r})" for r in REGIONS)]
        return [{"name": n, "status": "completed", "conclusion": "success", "run_attempt": 1} for n in done] + [
            {"name": "verify-signing", "status": "in_progress", "conclusion": None, "run_attempt": 1}
        ]


def public_get(fakes):
    """verify_public's fetch, served from each region's fake bucket instead of over HTTPS."""

    def get(url: str) -> bytes:
        host, key = url.split("://", 1)[1].split("/", 1)
        bucket, rest = host.split(".s3.", 1)
        return fakes[rest.removesuffix(".amazonaws.com")].body(bucket, key)

    return get


@pytest.fixture
def published(tmp_path, monkeypatch):
    head = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    monkeypatch.setenv("GITHUB_SHA", head)
    monkeypatch.setenv("GITHUB_RUN_ID", str(RUN_ID))
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    agents, agents_digest = build(tmp_path / "builds", "agents")
    dashboard, dashboard_digest = build(tmp_path / "builds", "dashboard")
    profiles = tmp_path / "signing-profiles.json"
    profiles.write_text(json.dumps({"schema": 1, "release": RELEASE, "prerelease": {"profileName": "opsybots_prerelease_1", "regions": {}}}))
    monkeypatch.setattr(publish, "PROFILES_FILE", profiles)
    monkeypatch.setattr(audit_signing, "PROFILES_FILE", profiles)
    fakes = {}
    for region in REGIONS:
        aws = FakeAws({RELEASE["profileName"]: {"status": "Active", **RELEASE["regions"][region]}})
        for bucket in (f"{PREFIX}-{region}", f"release-signing-opsybots-staging-{region}", PRIVATE):
            aws.create_bucket(bucket)
        aws.job_overrides = {"requestedBy": ROLE_SESSION, "jobOwner": OWNER, "jobInvoker": OWNER}
        fakes[region] = aws
    monkeypatch.setattr(publish, "Aws", lambda region, profile=None: fakes[region])
    real_show = publish.git_show
    # The notes are the one input HEAD may not hold yet; templates are read from HEAD for real.
    monkeypatch.setattr(publish, "git_show", lambda commit, path: NOTES if path == f"docs/releases/{VERSION}.md" else real_show(commit, path))
    preflight = tmp_path / "preflight.json"
    preflight.write_text(json.dumps({
        "version": VERSION, "regions": REGIONS, "kind": "feature", "advisories": [], "released_at": "2026-10-08T15:04:11Z",
        "line_first_released_on": "2026-10-08", "dry_run": False,
    }))
    for region in REGIONS:
        assert publish.main([
            "--region", region, "--preflight", str(preflight), "--agents-dir", str(agents), "--agents-digest", agents_digest,
            "--dashboard-dir", str(dashboard), "--dashboard-digest", dashboard_digest,
        ]) == 0
    monkeypatch.setattr(verify_public, "fetch", public_get(fakes))
    return SimpleNamespace(fakes=fakes, head=head, profiles=profiles)


def audit(published, capsys):
    capsys.readouterr()
    rc = audit_signing.main(
        ["--current-run-id", str(RUN_ID)], make_aws=lambda region, profile=None: published.fakes[region],
        make_gh=FakeGitHub(published.head), env={"GITHUB_REPOSITORY": "example-owner/example-repo", "GH_TOKEN": "token"},
    )
    return rc, capsys.readouterr()


def test_every_regions_leg_publishes_and_verify_public_and_the_audit_find_nothing_wrong(published, capsys):
    fakes = published.fakes
    signed = {r: len(fakes[r].list_jobs()) for r in REGIONS}
    agents, functions = len(layout.agent_ids(REPO)), len(layout.function_names(REPO))
    for region in REGIONS:
        record = json.loads(fakes[region].body(f"{PREFIX}-{region}", f"releases/{VERSION}.json"))
        assert record["region"] == region and record["commit"] == published.head and record["runId"] == RUN_ID
        assert sum(1 for a in record["artifacts"] if a["kind"] == "agent") == agents
        # Agents and functions are signed in every region; before v1.0.0 the dashboard's two zips are
        # signed in us-east-1 only, into the private bucket.
        assert signed[region] == agents + functions + (2 if region == "us-east-1" else 0)
        # Every template but the dashboard's is public from the start (install package decision 19).
        public_templates = {a["name"] for a in record["artifacts"] if a["kind"] == "template"}
        assert public_templates == {Path(t).name for t in layout.published_templates(REPO, published.head)} - {"opsybots-dashboard.yaml"}
    private = json.loads(fakes["us-east-1"].body(PRIVATE, f"releases/{VERSION}.json"))
    assert {a["name"] for a in private["artifacts"]} == {"dashboard-web", "dashboard-jobs", "dashboard-assets", "opsybots-dashboard.yaml"}

    capsys.readouterr()
    assert verify_public.main(["--version", VERSION]) == 0
    assert f"verified {VERSION} in {len(REGIONS)} regions: 0 problems" in capsys.readouterr().out

    rc, out = audit(published, capsys)
    assert rc == 0, out.err
    assert f"audited {sum(signed.values())} release-profile signatures in {len(REGIONS)} regions: 0 unexplained" in out.out


def test_an_object_changed_after_the_publish_is_found(published, capsys):
    region = REGIONS[-1]
    bucket = f"{PREFIX}-{region}"
    key = f"agents/{VERSION}/{layout.agent_ids(REPO)[0]}.zip"
    published.fakes[region]._put(bucket, key, b"not the signed zip", "application/zip")

    capsys.readouterr()
    assert verify_public.main(["--version", VERSION]) == 1
    err = capsys.readouterr().err.splitlines()
    assert len(err) == 1 and err[0].startswith(f"FAIL https://{bucket}.s3.{region}.amazonaws.com/{key}: agent hash ")
