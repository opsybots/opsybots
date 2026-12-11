# SPDX-License-Identifier: BUSL-1.1
"""preflight.evaluate on fixture facts (spec 6.1): every lettered refusal with a passing and a
failing fixture, numeric ordering, a run that crosses midnight, and the dry run's reported rules.
gather() runs against a throwaway repository and a fake GitHub (below) and live in release.yml's dry run (probe 4)."""

import copy
import io
import json
import subprocess
import urllib.error
from pathlib import Path

import pytest

import layout
import license as license_terms
import preflight
from versions import Version

REPO = Path(__file__).resolve().parents[3]
SHA = "c" * 40
REGIONS = ["us-east-1", "us-west-2"]
FEATURE_NOTES = "---\nkind: feature\nadvisories: []\n---\nThe 1.1 line.\n"
SECURITY_NOTES = "---\nkind: security\nadvisories: [OPSYBOTS-2027-002]\n---\nA fix.\n"


def index(releases, lines):
    return {"schema": 1, "updatedAt": "x", "lines": lines, "releases": releases}


PUBLISHED = index(
    [
        {"version": "v1.0.1", "line": "1.0", "releasedOn": "2027-02-01", "kind": "security", "advisories": ["OPSYBOTS-2027-001"]},
        {"version": "v1.0.0", "line": "1.0", "releasedOn": "2027-01-15", "kind": "feature", "advisories": []},
    ],
    [{"line": "1.0", "lts": True, "firstReleasedOn": "2027-01-15", "supportEndsOn": "2030-01-15", "latest": "v1.0.1"}],
)


def feature_facts():
    """v1.1.0 from main on 2027-04-01, everything in order."""
    return {
        "ref": "refs/heads/main",
        "sha": SHA,
        "actorId": "1034048",
        "releaserId": "1034048",
        "releasedAt": "2027-04-01T16:00:00Z",
        "manifestVersion": "v1.1.0",
        "homeRegions": REGIONS,
        "releaseLine": {"line": "1.1", "firstReleasedOn": "2027-04-01"},
        "templateDefaults": {"cloudformation/opsybots-onboarding.yaml": "v1.1.0"},
        "indexes": {r: copy.deepcopy(PUBLISHED) for r in REGIONS},
        "tags": ["v0.35.0", "v0.36.0", "v1.0.0", "v1.0.1"],
        "releaseBranches": ["release/1.0"],
        "patchCommits": [],
        "citedReachable": {},
        "mergedPr": {"number": 700, "checks": {"check": "success", "checks": "success"}},
        "checkAgents": {"ok": True, "output": "check-agents OK (offline)"},
        "notes": {"exists": True, "text": FEATURE_NOTES, "leakScanOk": True, "leakScanOutput": ""},
        "canary": {"commit": SHA, "passed": True},
        "license": {"spdx": "BUSL-1.1"},
        "dashboardLicense": {"spdx": "LicenseRef-Opsybots-Commercial"},
    }


def commit(sha, message, changes_version=False, disallowed=()):
    return {"sha": sha, "message": message, "files": [], "changesVersion": changes_version, "disallowed": list(disallowed)}


MAIN_FIX = "d" * 40


def patch_facts():
    """v1.0.2 from release/1.0 on 2027-03-01: one backport, then the release commit."""
    f = feature_facts()
    f.update(
        {
            "ref": "refs/heads/release/1.0",
            "manifestVersion": "v1.0.2",
            "releasedAt": "2027-03-01T09:00:00Z",
            "releaseLine": {"line": "1.0", "firstReleasedOn": "2027-01-15"},
            "templateDefaults": {"cloudformation/opsybots-onboarding.yaml": "v1.0.2"},
            "lineStartRecord": {"version": "v1.0.0", "releasedOn": "2027-01-15"},
            "patchCommits": [
                commit("1" * 40, f"fix: a thing\n\n(cherry picked from commit {MAIN_FIX})\n"),
                commit("2" * 40, "release: v1.0.2\n", changes_version=True),
            ],
            "citedReachable": {MAIN_FIX: True},
            "notes": {"exists": True, "text": SECURITY_NOTES, "leakScanOk": True, "leakScanOutput": ""},
        }
    )
    f.pop("canary")
    return f


def rules(outcome):
    return [r for r, _ in outcome.refusals]


def test_a_correct_line_start_passes():
    out = preflight.evaluate(feature_facts(), dry_run=False)
    assert out.refusals == [] and out.reported == []
    assert out.outputs["version"] == "v1.1.0" and out.outputs["kind"] == "feature"
    assert out.outputs["carry_forward"] is False
    assert "newest" not in out.outputs, "nothing reads it: the mirror no longer asks whether a release is the newest"
    assert out.outputs["released_on"] == "2027-04-01"


def test_a_correct_patch_passes():
    out = preflight.evaluate(patch_facts(), dry_run=False)
    assert out.refusals == []
    assert out.outputs["kind"] == "security" and out.outputs["advisories"] == ["OPSYBOTS-2027-002"]


def mutate(base, **changes):
    f = base()
    for k, v in changes.items():
        f[k] = v
    return f


CASES = [
    ("R1a", mutate(feature_facts, manifestVersion="v1.1")),
    ("R1b", mutate(feature_facts, ref="refs/heads/release/1.0")),
    ("R1b", mutate(patch_facts, ref="refs/heads/main")),
    ("R1b", mutate(patch_facts, ref="refs/heads/release/1.1")),
    ("R1c", mutate(feature_facts, actorId="49699333")),
    # The releaser comes from the identity file (gather), not a constant: the actor matches the old
    # constant here and still refuses, because the file names another user.
    ("R1c", mutate(feature_facts, releaserId="42")),
    # On a .0, an existing tag of the version also trips R2c (its line is tagged); a patch shows R2b alone.
    ("R2b", mutate(patch_facts, tags=["v1.0.0", "v1.0.1", "v1.0.2"])),
    ("R2c", mutate(feature_facts, tags=["v1.0.0", "v1.2.0"])),
    ("R2d", mutate(feature_facts, releaseBranches=["release/1.0", "release/1.1"])),
    # An unreadable branch list must refuse, never read as "no such branch".
    ("R2d", mutate(feature_facts, releaseBranches={"error": "GET /git/matching-refs: HTTP 403: forbidden"})),
    ("R3", mutate(feature_facts, releaseLine={"line": "1.0", "firstReleasedOn": "2027-04-01"})),
    ("R3", mutate(feature_facts, releaseLine={"error": "tools/dashboard/lib/license/release-line.ts: RELEASE_LINE not found"})),
    ("R3", mutate(feature_facts, templateDefaults={"cloudformation/opsybots-onboarding.yaml": "v1.0.1"})),
    ("R3", mutate(feature_facts, templateDefaults={"cloudformation/opsybots-onboarding.yaml": None})),
    # No published template at all is no template whose default could be checked.
    ("R3", mutate(feature_facts, templateDefaults={})),
    ("R4a", mutate(feature_facts, releaseLine={"line": "1.1", "firstReleasedOn": "2027-03-31"})),
    ("R4b", mutate(patch_facts, releaseLine={"line": "1.0", "firstReleasedOn": "2027-01-16"})),
    ("R4b", mutate(patch_facts, lineStartRecord={"error": "403"})),
    ("R6a", mutate(patch_facts, tags=["v0.35.0", "v0.36.0"])),
    ("R7a", mutate(feature_facts, mergedPr=None)),
    ("R7a", mutate(feature_facts, mergedPr={"number": 1, "checks": {"check": "success", "checks": "failure"}})),
    ("R7a", mutate(feature_facts, mergedPr={"number": 1, "checks": {"check": "success"}})),
    ("R7b", mutate(feature_facts, checkAgents={"ok": False, "output": "Check 4 failed"})),
    ("R7c", mutate(feature_facts, notes={"exists": False})),
    ("R7c", mutate(feature_facts, notes={"exists": True, "text": SECURITY_NOTES, "leakScanOk": True, "leakScanOutput": ""})),
    ("R7c", mutate(feature_facts, notes={"exists": True, "text": FEATURE_NOTES, "leakScanOk": False, "leakScanOutput": "leak: example-token"})),
    ("R7c", mutate(patch_facts, notes={"exists": True, "text": "---\nkind: maintenance\nadvisories: [CVE-2027-1234]\n---\nx\n", "leakScanOk": True, "leakScanOutput": ""})),
    ("R7d", mutate(feature_facts, canary={"commit": SHA, "passed": False})),
    ("R7d", mutate(feature_facts, canary={"commit": None, "passed": False, "error": "no commit touches a canary path"})),
]


@pytest.mark.parametrize(("rule", "facts"), CASES, ids=[f"{r}-{i}" for i, (r, _) in enumerate(CASES)])
def test_each_refusal_fires_on_its_own(rule, facts):
    assert rules(preflight.evaluate(facts, dry_run=False)) == [rule]


def test_r2a_an_unreadable_index_is_an_error_never_no_releases():
    f = feature_facts()
    f["indexes"]["us-west-2"] = {"error": "HTTP Error 403: Forbidden"}
    assert rules(preflight.evaluate(f, dry_run=False)) == ["R2a"]


@pytest.mark.parametrize(
    "bad",
    [
        pytest.param({}, id="an-empty-object"),
        pytest.param([], id="a-list"),
        pytest.param("releases", id="a-string"),
        pytest.param(None, id="null"),
        pytest.param({"lines": []}, id="no-releases"),
        pytest.param({"releases": []}, id="no-lines"),
        pytest.param({"releases": {}, "lines": []}, id="releases-not-a-list"),
        pytest.param({"releases": [], "lines": {}}, id="lines-not-a-list"),
    ],
)
def test_r2a_an_index_of_the_wrong_shape_is_an_error_never_nothing_published(bad):
    """Every region serving the same wrong shape must not read as "no release yet"."""
    f = feature_facts()
    f["indexes"] = {r: copy.deepcopy(bad) for r in REGIONS}
    out = preflight.evaluate(f, dry_run=False)
    assert rules(out) == ["R2a", "R2a"]
    assert all("is not an object with a releases list and a lines list" in m for _, m in out.refusals)


def test_r2a_one_region_with_the_wrong_shape_is_its_own_error():
    f = feature_facts()
    f["indexes"]["us-west-2"] = {"schema": 1}
    out = preflight.evaluate(f, dry_run=False)
    assert out.refusals == [("R2a", "cannot read releases/index.json in us-west-2: it is not an object with a releases list and a lines list")]


def test_r2a_indexes_that_disagree_or_already_list_the_version():
    f = feature_facts()
    f["indexes"]["us-west-2"]["releases"].pop(0)
    assert "R2a" in rules(preflight.evaluate(f, dry_run=False))
    f = feature_facts()
    for i in f["indexes"].values():
        i["releases"].insert(0, {"version": "v1.1.0", "line": "1.1", "releasedOn": "2027-04-01", "kind": "feature", "advisories": []})
    assert "R2a" in rules(preflight.evaluate(f, dry_run=False))


def test_r2e_a_patch_must_be_its_lines_next():
    f = patch_facts()
    f["manifestVersion"] = "v1.0.3"
    f["templateDefaults"] = {"cloudformation/opsybots-onboarding.yaml": "v1.0.3"}
    assert rules(preflight.evaluate(f, dry_run=False)) == ["R2e"]


def test_r2e_a_line_from_before_release_yml_takes_no_patch():
    f = patch_facts()
    f.update(license={"spdx": "Apache-2.0"}, manifestVersion="v0.35.1", ref="refs/heads/release/0.35", releaseLine={"line": "0.35", "firstReleasedOn": "2026-09-15"},
             templateDefaults={"cloudformation/opsybots-onboarding.yaml": "v0.35.1"}, lineStartRecord={"error": "403"})
    assert rules(preflight.evaluate(f, dry_run=False)) == ["R2e", "R4b"]


def test_r5_a_patch_after_the_support_end_is_refused_and_the_last_day_is_inside():
    f = patch_facts()
    for i in f["indexes"].values():
        i["lines"][0]["supportEndsOn"] = "2027-03-01"
    assert rules(preflight.evaluate(f, dry_run=False)) == []
    for i in f["indexes"].values():
        i["lines"][0]["supportEndsOn"] = "2027-02-28"
    assert rules(preflight.evaluate(f, dry_run=False)) == ["R5"]


def test_r5_a_patch_on_a_supported_line_needs_its_lines_entry():
    """Without the line's entry its support end is unknown, which must refuse, never pass."""
    f = patch_facts()
    for i in f["indexes"].values():
        i["lines"] = []
    out = preflight.evaluate(f, dry_run=False)
    assert out.refusals == [("R5", "no releases/index.json lists line 1.0, so its support end is unknown")]


def test_r5_does_not_apply_to_a_0_x_line():
    f = patch_facts()
    zero = index([{"version": "v0.36.0", "line": "0.36", "releasedOn": "2026-10-08", "kind": "feature", "advisories": []}],
                 [{"line": "0.36", "lts": False, "firstReleasedOn": "2026-10-08", "latest": "v0.36.0"}])
    f.update(license={"spdx": "Apache-2.0"}, manifestVersion="v0.36.1", ref="refs/heads/release/0.36", releaseLine={"line": "0.36", "firstReleasedOn": "2026-10-08"},
             templateDefaults={"cloudformation/opsybots-onboarding.yaml": "v0.36.1"}, lineStartRecord={"releasedOn": "2026-10-08"},
             indexes={r: copy.deepcopy(zero) for r in REGIONS}, releasedAt="2031-01-01T00:00:00Z")
    assert rules(preflight.evaluate(f, dry_run=False)) == []


def test_r6a_the_release_commit_must_be_single_last_and_narrow():
    f = patch_facts()
    f["patchCommits"].append(commit("3" * 40, "release: again\n", changes_version=True))
    assert rules(preflight.evaluate(f, dry_run=False)) == ["R6a"]
    f = patch_facts()
    f["patchCommits"].reverse()
    assert rules(preflight.evaluate(f, dry_run=False)) == ["R6a"]
    f = patch_facts()
    f["patchCommits"][-1]["disallowed"] = ["agents/cost-watchdog/src/x.py"]
    assert rules(preflight.evaluate(f, dry_run=False)) == ["R6a"]


def test_r6b_every_other_commit_is_a_cherry_pick_or_a_backport():
    f = patch_facts()
    f["patchCommits"][0]["message"] = "fix: written on the branch\n"
    assert rules(preflight.evaluate(f, dry_run=False)) == ["R6b"]
    f["patchCommits"][0]["message"] = f"fix: adapted\n\nBackport-of: {MAIN_FIX}\n"
    assert rules(preflight.evaluate(f, dry_run=False)) == []


def test_r6c_a_cited_commit_must_be_on_main():
    f = patch_facts()
    f["citedReachable"] = {MAIN_FIX: False}
    assert rules(preflight.evaluate(f, dry_run=False)) == ["R6c"]


def test_versions_order_numerically_in_r2c():
    f = feature_facts()
    f.update(manifestVersion="v1.10.0", releaseLine={"line": "1.10", "firstReleasedOn": "2027-04-01"},
             templateDefaults={"cloudformation/opsybots-onboarding.yaml": "v1.10.0"}, tags=["v1.9.0", "v1.0.0"])
    assert rules(preflight.evaluate(f, dry_run=False)) == []
    f.update(tags=["v1.10.0"])
    assert rules(preflight.evaluate(f, dry_run=False)) == ["R2b", "R2c"]


def test_released_on_is_the_utc_date_of_releasedat_even_in_the_last_second_of_the_day():
    """released_on is read from releasedAt, the one timestamp preflight fixes; a run that ends after
    midnight still carries the date it started on."""
    f = feature_facts()
    f["releasedAt"] = "2027-04-01T23:59:59Z"
    assert preflight.evaluate(f, dry_run=False).outputs["released_on"] == "2027-04-01"


def test_the_dry_run_reports_history_dates_support_canary_and_missing_notes():
    f = feature_facts()
    f.update(tags=f["tags"] + ["v1.1.0"], releaseLine={"line": "1.1", "firstReleasedOn": "2027-03-01"},
             canary={"commit": SHA, "passed": False}, notes={"exists": False})
    out = preflight.evaluate(f, dry_run=True)
    assert out.refusals == []
    assert sorted(r for r, _ in out.reported) == ["R2b", "R2c", "R4a", "R7c", "R7d"]


def test_the_dry_run_still_refuses_everything_else():
    f = feature_facts()
    f.update(actorId="1", notes={"exists": True, "text": FEATURE_NOTES, "leakScanOk": False, "leakScanOutput": "leak"})
    assert rules(preflight.evaluate(f, dry_run=True)) == ["R1c", "R7c"]


def test_a_second_lts_line_inside_300_days_warns_without_refusing():
    f = feature_facts()
    f.update(manifestVersion="v2.0.0", releaseLine={"line": "2.0", "firstReleasedOn": "2027-04-01"},
             templateDefaults={"cloudformation/opsybots-onboarding.yaml": "v2.0.0"})
    out = preflight.evaluate(f, dry_run=False)
    assert out.refusals == []
    assert out.warnings and "76 days after the previous LTS line" in out.warnings[0]


def test_a_patch_on_the_newest_line_carries_forward():
    f = patch_facts()
    out = preflight.evaluate(f, dry_run=False)
    assert out.outputs["carry_forward"] is True


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def test_classify_commit_finds_the_release_commit_and_what_else_it_touches(tmp_path):
    git(tmp_path, "init", "-q")
    (tmp_path / "agents.manifest.json").write_text('{\n  "artifactVersion": "v1.0.1",\n  "agents": []\n}\n')
    (tmp_path / "onboarding.yaml").write_text("  ArtifactVersion:\n    Type: String\n    Default: v1.0.1\n")
    git(tmp_path, "add", "-A")
    git(tmp_path, "-c", "user.email=x@example.com", "-c", "user.name=x", "commit", "-qm", "base")
    (tmp_path / "agents.manifest.json").write_text('{\n  "artifactVersion": "v1.0.2",\n  "agents": []\n}\n')
    (tmp_path / "onboarding.yaml").write_text("  ArtifactVersion:\n    Type: String\n    Default: v1.0.2\n")
    (tmp_path / "sneaky.py").write_text("x = 1\n")
    git(tmp_path, "add", "-A")
    git(tmp_path, "-c", "user.email=x@example.com", "-c", "user.name=x", "commit", "-qm", "release: v1.0.2")
    c = preflight.classify_commit(tmp_path, git(tmp_path, "rev-parse", "HEAD"), "v1.0.2", ["onboarding.yaml"])
    assert c["changesVersion"] is True
    assert c["disallowed"] == ["sneaky.py"]


class _PullsGh:
    """Just the two GitHub calls R7a's lookup makes."""

    def __init__(self, commit_pulls, closed):
        self.commit_pulls, self.closed, self.calls = commit_pulls, closed, []

    def get(self, path, params=None):
        self.calls.append(path)
        return self.commit_pulls

    def paged(self, path, key=None, params=None, limit=20):
        self.calls.append((path, params["base"], params["state"]))
        return self.closed


def test_r7a_finds_a_main_commit_through_its_commit():
    pr = {"number": 7, "merged_at": "2026-10-20T00:00:00Z", "base": {"ref": "main"}}
    gh = _PullsGh([pr], [])
    assert preflight.merged_pull_request(gh, "a" * 40, "main") == pr
    assert gh.calls == [f"/repos/{{repo}}/commits/{'a' * 40}/pulls"]


def test_r7a_finds_a_release_branch_commit_by_merge_commit_sha():
    # commits/{sha}/pulls returns only open pull requests off the default branch, so it is not asked.
    sha = "b" * 40
    other = {"number": 8, "merged_at": "2027-01-01T00:00:00Z", "merge_commit_sha": "c" * 40}
    ours = {"number": 9, "merged_at": "2027-01-02T00:00:00Z", "merge_commit_sha": sha}
    gh = _PullsGh([], [other, ours])
    assert preflight.merged_pull_request(gh, sha, "release/1.0") == ours
    assert gh.calls == [("/repos/{repo}/pulls", "release/1.0", "closed")]


def test_r7a_finds_nothing_for_a_closed_unmerged_pull_request():
    sha = "d" * 40
    gh = _PullsGh([], [{"number": 10, "merged_at": None, "merge_commit_sha": sha}])
    assert preflight.merged_pull_request(gh, sha, "release/1.0") is None


# ---- refusals that used to pass when a read failed ---------------------------------------------


def test_r2d_an_unreadable_branch_list_says_so():
    f = mutate(feature_facts, releaseBranches={"error": "HTTP 403: forbidden"})
    assert preflight.evaluate(f, dry_run=False).refusals == [("R2d", "cannot read release branches: HTTP 403: forbidden")]


def test_r2d_an_unreadable_branch_list_is_reported_in_a_dry_run():
    f = mutate(feature_facts, releaseBranches={"error": "HTTP 403: forbidden"})
    out = preflight.evaluate(f, dry_run=True)
    assert out.refusals == [] and [r for r, _ in out.reported] == ["R2d"]


def test_a_patch_does_not_need_the_branch_list():
    assert rules(preflight.evaluate(mutate(patch_facts, releaseBranches={"error": "x"}), dry_run=False)) == []


def test_r3_names_a_template_without_a_recognizable_default():
    f = mutate(feature_facts, templateDefaults={"cloudformation/opsybots-onboarding.yaml": None})
    out = preflight.evaluate(f, dry_run=False)
    assert out.refusals == [("R3", "cloudformation/opsybots-onboarding.yaml has no recognizable version (an ArtifactVersion default or Mappings.Release.Opsybots.Version)")]


def test_r3_names_a_template_whose_version_is_not_the_manifests():
    f = mutate(feature_facts, templateDefaults={"cloudformation/opsybots-dashboard.yaml": "v1.0.1"})
    out = preflight.evaluate(f, dry_run=False)
    assert out.refusals == [("R3", "cloudformation/opsybots-dashboard.yaml's version is v1.0.1, not v1.1.0")]


def test_r3_names_an_unreadable_release_line():
    message = "tools/dashboard/lib/license/release-line.ts: RELEASE_LINE not found"
    out = preflight.evaluate(mutate(feature_facts, releaseLine={"error": message}), dry_run=False)
    assert out.refusals == [("R3", message)]


def test_r6a_without_an_earlier_tag_says_the_tags_may_not_be_fetched():
    out = preflight.evaluate(mutate(patch_facts, tags=["v0.35.0"]), dry_run=False)
    assert [r for r, _ in out.refusals] == ["R6a"]
    assert "no earlier v1.0.N tag in this checkout (were tags fetched?)" in out.refusals[0][1]
    assert "found 0" not in out.refusals[0][1]


def test_r6c_says_when_origin_main_is_missing():
    f = patch_facts()
    f["citedReachable"] = {MAIN_FIX: False}
    plain = preflight.evaluate(f, dry_run=False).refusals[0][1]
    assert "origin/main" not in plain
    f["originMain"] = False
    assert "origin/main is missing from this checkout" in preflight.evaluate(f, dry_run=False).refusals[0][1]


def test_r7d_names_why_the_canary_check_failed():
    f = mutate(feature_facts, canary={"commit": SHA, "passed": False, "error": "GET /runs: HTTP 500: boom"})
    (_, message), = preflight.evaluate(f, dry_run=False).refusals
    assert SHA[:12] in message and "HTTP 500: boom" in message
    assert "or a later commit with the same canary-path content" in message
    f = mutate(feature_facts, canary={"commit": None, "passed": False, "error": "no commit touches a canary path"})
    (_, message), = preflight.evaluate(f, dry_run=False).refusals
    assert "no commit touches a canary path" in message and "any canary-path commit" in message
    assert "later commit" not in message


def test_zero_x_lines_order_numerically_0_10_follows_0_9():
    zero = index([{"version": "v0.9.0", "line": "0.9", "releasedOn": "2026-10-01", "kind": "feature", "advisories": []}],
                 [{"line": "0.9", "lts": False, "firstReleasedOn": "2026-10-01", "latest": "v0.9.0"}])
    f = feature_facts()
    f.update(license={"spdx": "Apache-2.0"}, manifestVersion="v0.10.0", releaseLine={"line": "0.10", "firstReleasedOn": "2027-04-01"},
             templateDefaults={"cloudformation/opsybots-onboarding.yaml": "v0.10.0"}, tags=["v0.9.0"],
             releaseBranches=["release/0.9"], indexes={r: copy.deepcopy(zero) for r in REGIONS})
    assert rules(preflight.evaluate(f, dry_run=False)) == []
    # the other way round: 0.9 is not newer than a 0.10 tag that already exists
    f.update(manifestVersion="v0.9.0", releaseLine={"line": "0.9", "firstReleasedOn": "2027-04-01"},
             templateDefaults={"cloudformation/opsybots-onboarding.yaml": "v0.9.0"}, tags=["v0.10.0"],
             releaseBranches=[], indexes={r: index([], []) for r in REGIONS})
    assert rules(preflight.evaluate(f, dry_run=False)) == ["R2c"]


# ---- the template reader ------------------------------------------------------------------------

PARAMS = """AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Prefix:
    Type: String
    Default: opsybots
  ArtifactVersion:
{body}
  Other:
    Type: String
    Default: v9.9.9
Resources: {{}}
"""


def params(*body):
    return PARAMS.format(body="\n".join(f"    {line}" for line in body))


def test_template_default_reads_a_default_with_other_keys_between():
    assert preflight.template_default(params("Type: String", "Description: Pinned.", "Default: v1.2.3")) == "v1.2.3"
    assert preflight.template_default(params("Default: v1.2.3", "Type: String", 'AllowedPattern: "^v[0-9.]+$"')) == "v1.2.3"


def test_template_default_reads_quotes_and_a_trailing_comment():
    assert preflight.template_default(params("Type: String", 'Default: "v1.2.3"')) == "v1.2.3"
    assert preflight.template_default(params("Type: String", "Default: 'v1.2.3'")) == "v1.2.3"
    assert preflight.template_default(params("Type: String", "Default: v1.2.3  # pinned")) == "v1.2.3"


def test_template_default_is_none_without_a_default_of_its_own():
    # the next parameter's Default must not be taken as this one's
    assert preflight.template_default(params("Type: String", "Description: no default here")) is None
    assert preflight.template_default(params("Type: String", "Default:")) is None


def test_template_default_is_none_without_the_parameter():
    no_param = "Parameters:\n  Prefix:\n    Type: String\n    Default: opsybots\nResources: {}\n"
    assert preflight.template_default(no_param) is None
    assert preflight.template_default("Resources: {}\n") is None


def test_template_default_ignores_an_artifactversion_key_outside_parameters():
    elsewhere = "Parameters:\n  Prefix:\n    Type: String\nMappings:\n  ArtifactVersion:\n    Default: v9.9.9\n"
    assert preflight.template_default(elsewhere) is None


def test_template_version_reads_every_published_template_and_default_reads_the_onboarding_one():
    manifest = json.loads((REPO / "agents.manifest.json").read_text())
    real = (REPO / "cloudformation/opsybots-onboarding.yaml").read_text()
    assert preflight.template_default(real) == manifest["artifactVersion"]
    templates = layout.published_templates(REPO, "HEAD")
    assert set(layout.DASHBOARD_TEMPLATES) <= set(templates)
    for t in templates:
        assert preflight.template_version((REPO / t).read_text()) == manifest["artifactVersion"], f"{t} has no readable version"


DASHBOARD = """Mappings:
  Release:
    Opsybots:
      Version: v1.2.3
Resources: {}
"""


def test_template_version_reads_the_parameter_default_or_the_release_mapping():
    assert preflight.template_version(params("Type: String", "Default: v1.2.3")) == "v1.2.3"
    assert preflight.template_version(DASHBOARD) == "v1.2.3"
    assert preflight.template_version("Resources: {}\n") is None
    assert preflight.template_version(DASHBOARD.replace("Opsybots:", "Other:")) is None


@pytest.mark.parametrize("line,ok", [
    ("    Default: v1.2.3", True),
    ("      Version: v1.2.3", True),
    ("  ApiDeploymentV1x2x3:", True),
    ("  ApiDeploymentV1x2x3Closed:", True),
    ("      DeploymentId: !If [DisableEndpoint, !Ref ApiDeploymentV1x2x3Closed, !Ref ApiDeploymentV1x2x3]", True),
    ("      Version: !FindInMap [Release, Opsybots, Version]", False),
    ("  ApiDeploymentV1x2x3Other:", False),
    ("      Handler: lambda-install.handler", False),
])
def test_a_release_commit_may_change_only_the_templates_version_lines(line, ok):
    assert preflight.template_line_allowed(line) is ok


def test_read_release_line_reports_a_file_that_changed_shape_or_is_missing(tmp_path):
    path = "tools/dashboard/lib/license/release-line.ts"
    assert preflight.read_release_line(tmp_path)["error"].startswith(f"{path}: ")
    (tmp_path / "tools/dashboard/lib/license").mkdir(parents=True)
    (tmp_path / path).write_text("export const RELEASE_LINE = { line: '1.0' };\n")
    assert preflight.read_release_line(tmp_path) == {"error": f"{path}: RELEASE_LINE not found"}


# ---- the canary ---------------------------------------------------------------------------------


class _CanaryGh:
    """The two GitHub reads the canary check makes: the workflow's runs, then each run's jobs.

    With `by_sha` the runs are those of the head_sha asked for, as GitHub filters them; without it
    every query gets `runs`. `shas` records each head_sha asked for, `error_sha` the one that errors."""

    def __init__(self, runs, jobs_by_run, error=None, jobs_error=None, by_sha=None, error_sha=None):
        self.runs, self.jobs_by_run, self.error, self.jobs_error = runs, jobs_by_run, error, jobs_error
        self.by_sha, self.error_sha, self.calls, self.shas = by_sha, error_sha, [], []

    def get(self, path, params=None):
        self.calls.append(path)
        self.shas.append((params or {}).get("head_sha"))
        if self.error or (self.error_sha and self.shas[-1] == self.error_sha):
            raise preflight.GitHubError(self.error or "GET /runs: HTTP 500: boom")
        if self.by_sha is not None:
            return {"workflow_runs": self.by_sha.get(self.shas[-1], [])}
        return {"workflow_runs": self.runs}

    def paged(self, path, key=None, params=None, limit=20):
        self.calls.append(path)
        assert key == "jobs"
        if self.jobs_error:
            raise preflight.GitHubError(self.jobs_error)
        return self.jobs_by_run[int(path.split("/runs/")[1].split("/")[0])]


def commit_all(repo, message):
    git(repo, "add", "-A")
    git(repo, "-c", "user.email=x@example.com", "-c", "user.name=x", "commit", "-qm", message)


CANARY_WORKFLOW = 'on:\n  push:\n    paths:\n      - "agents/**"\n      - "uv.lock"\n  workflow_dispatch:\n'


def canary_repo(tmp_path, touching=True):
    git(tmp_path, "init", "-q")
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "agents-canary.yml").write_text(CANARY_WORKFLOW)
    if touching:
        (tmp_path / "agents").mkdir()
        (tmp_path / "agents" / "a.py").write_text("x = 1\n")
    commit_all(tmp_path, "canary change")
    (tmp_path / "docs.md").write_text("later\n")
    commit_all(tmp_path, "docs only")
    return git(tmp_path, "rev-parse", "HEAD")


def job(conclusion):
    return {"name": "j", "conclusion": conclusion}


def test_the_canary_passes_on_a_run_with_a_successful_job(tmp_path):
    head = canary_repo(tmp_path)
    gh = _CanaryGh([{"id": 1}], {1: [job("success"), job("skipped")]})
    result = preflight.canary_status(tmp_path, head, gh)
    assert result["passed"] is True and result["commit"] == git(tmp_path, "rev-parse", "HEAD~1")
    assert "error" not in result
    assert gh.calls == ["/repos/{repo}/actions/workflows/agents-canary.yml/runs", "/repos/{repo}/actions/runs/1/jobs"]


def test_a_run_whose_jobs_were_all_skipped_is_not_a_pass(tmp_path):
    head = canary_repo(tmp_path)
    gh = _CanaryGh([{"id": 1}], {1: [job("skipped"), job("skipped")]})
    assert preflight.canary_status(tmp_path, head, gh)["passed"] is False


def test_a_later_good_run_passes_after_a_failed_one(tmp_path):
    head = canary_repo(tmp_path)
    gh = _CanaryGh([{"id": 1}, {"id": 2}], {1: [job("success"), job("failure")], 2: [job("success")]})
    assert preflight.canary_status(tmp_path, head, gh)["passed"] is True


@pytest.mark.parametrize("bad", ["failure", "cancelled", "timed_out", "action_required", None])
def test_a_run_with_a_bad_or_unfinished_job_is_not_a_pass(bad):
    assert preflight.run_passed([job("success"), job(bad)]) is False


def test_a_run_with_no_jobs_is_not_a_pass():
    assert preflight.run_passed([]) is False


def test_a_github_error_reading_the_canary_is_a_refusal_with_its_message(tmp_path):
    head = canary_repo(tmp_path)
    result = preflight.canary_status(tmp_path, head, _CanaryGh([], {}, error="GET /runs: HTTP 500: boom"))
    assert result["passed"] is False and "HTTP 500: boom" in result["error"]
    result = preflight.canary_status(tmp_path, head, _CanaryGh([{"id": 1}], {}, jobs_error="GET /jobs: HTTP 502: bad"))
    assert result["passed"] is False and "HTTP 502: bad" in result["error"]


def test_canary_paths_ignore_comments_in_the_workflow(tmp_path):
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "agents-canary.yml").write_text(
        'on:\n  push:\n    paths:\n      - "agents/**"\n      # a note on its own line\n'
        '      - "LICENSE" # a note after the path\n      - uv.lock\n  workflow_dispatch:\n'
    )
    assert preflight.canary_paths(tmp_path) == ["agents", "LICENSE", "uv.lock"]


def canary_history(tmp_path):
    """older (the workflow, no canary-path code) <- changed (agents/a.py, the newest canary-path
    commit) <- mid <- head (docs only), plus `other`, a head on an unrelated branch off older."""
    git(tmp_path, "init", "-q")
    branch = git(tmp_path, "symbolic-ref", "--short", "HEAD")
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "agents-canary.yml").write_text(CANARY_WORKFLOW)
    commit_all(tmp_path, "older")
    shas = {"older": git(tmp_path, "rev-parse", "HEAD")}
    (tmp_path / "agents").mkdir()
    (tmp_path / "agents" / "a.py").write_text("x = 1\n")
    commit_all(tmp_path, "changed")
    shas["changed"] = git(tmp_path, "rev-parse", "HEAD")
    for name in ("mid", "head"):
        (tmp_path / f"{name}.md").write_text("docs\n")
        commit_all(tmp_path, name)
        shas[name] = git(tmp_path, "rev-parse", "HEAD")
    git(tmp_path, "checkout", "-q", "--detach", shas["older"])
    (tmp_path / "other.md").write_text("elsewhere\n")
    commit_all(tmp_path, "other")
    shas["other"] = git(tmp_path, "rev-parse", "HEAD")
    git(tmp_path, "checkout", "-q", branch)
    shas["branch"] = branch
    return shas


def passing(*shas):
    """A canary run that passed on each of `shas`, keyed as GitHub filters them by head_sha."""
    return {sha: [{"id": i}] for i, sha in enumerate(shas, start=1)}, {i: [job("success")] for i in range(1, len(shas) + 1)}


def test_a_pass_on_a_later_commit_with_the_same_canary_content_counts(tmp_path):
    """A rebase merge runs the canary on the push head alone: the newest canary-path commit never gets a run."""
    c = canary_history(tmp_path)
    by_sha, jobs = passing(c["head"])
    result = preflight.canary_status(tmp_path, c["head"], _CanaryGh([], jobs, by_sha=by_sha))
    assert result == {"commit": c["changed"], "passed": True, "ranOn": c["head"]}


def test_the_newest_canary_path_commit_is_tried_first_and_named_when_it_is_the_one(tmp_path):
    c = canary_history(tmp_path)
    by_sha, jobs = passing(c["changed"], c["head"])
    gh = _CanaryGh([], jobs, by_sha=by_sha)
    result = preflight.canary_status(tmp_path, c["head"], gh)
    assert result == {"commit": c["changed"], "passed": True, "ranOn": c["changed"]}
    assert gh.shas == [c["changed"]]


def test_a_pass_on_a_commit_that_is_not_between_them_does_not_count(tmp_path):
    """An unrelated branch head, and the commit before the canary-path change, both lack its content."""
    c = canary_history(tmp_path)
    by_sha, jobs = passing(c["other"], c["older"])
    gh = _CanaryGh([], jobs, by_sha=by_sha)
    result = preflight.canary_status(tmp_path, c["head"], gh)
    assert result == {"commit": c["changed"], "passed": False}
    assert sorted(gh.shas) == sorted([c["changed"], c["mid"], c["head"]])


def test_no_pass_anywhere_between_them_still_refuses(tmp_path):
    c = canary_history(tmp_path)
    gh = _CanaryGh([], {1: [job("failure")]}, by_sha={c["head"]: [{"id": 1}]})
    assert preflight.canary_status(tmp_path, c["head"], gh) == {"commit": c["changed"], "passed": False}
    assert preflight.canary_status(tmp_path, c["head"], _CanaryGh([], {}, by_sha={})) == {"commit": c["changed"], "passed": False}


def test_a_github_error_on_a_later_commit_refuses_with_its_message(tmp_path):
    c = canary_history(tmp_path)
    gh = _CanaryGh([], {}, by_sha={}, error_sha=c["head"])
    result = preflight.canary_status(tmp_path, c["head"], gh)
    assert result["passed"] is False and "HTTP 500: boom" in result["error"] and "ranOn" not in result


def test_the_walk_past_the_newest_canary_path_commit_is_bounded(tmp_path, monkeypatch):
    c = canary_history(tmp_path)
    by_sha, jobs = passing(c["mid"])
    monkeypatch.setattr(preflight, "CANARY_WALK_LIMIT", 1)  # only head is walked; mid is one further
    gh = _CanaryGh([], jobs, by_sha=by_sha)
    assert preflight.canary_status(tmp_path, c["head"], gh)["passed"] is False
    assert gh.shas == [c["changed"], c["head"]]
    monkeypatch.setattr(preflight, "CANARY_WALK_LIMIT", 2)
    assert preflight.canary_status(tmp_path, c["head"], _CanaryGh([], jobs, by_sha=by_sha))["ranOn"] == c["mid"]


def test_a_side_branch_commit_with_different_canary_content_never_counts(tmp_path):
    """`merge -s ours` keeps main's canary-path content, so the log names `changed` as the newest
    canary-path commit, yet the side commit is in `changed..head` and its content differs. Only a run
    on a commit whose canary-path content is identical to `changed` is evidence for `changed`."""
    c = canary_history(tmp_path)
    git(tmp_path, "checkout", "-q", "-b", "side", c["changed"])
    (tmp_path / "agents" / "a.py").write_text("x = 2\n")
    commit_all(tmp_path, "side")
    side = git(tmp_path, "rev-parse", "HEAD")
    git(tmp_path, "checkout", "-q", c["branch"])
    git(tmp_path, "-c", "user.email=x@example.com", "-c", "user.name=x", "merge", "-q", "-s", "ours", "--no-edit", "side")
    merge = git(tmp_path, "rev-parse", "HEAD")
    assert git(tmp_path, "log", "-1", "--format=%H", merge, "--", "agents") == c["changed"]
    by_sha, jobs = passing(side)
    assert preflight.canary_status(tmp_path, merge, _CanaryGh([], jobs, by_sha=by_sha)) == {"commit": c["changed"], "passed": False}
    by_sha, jobs = passing(merge)
    assert preflight.canary_status(tmp_path, merge, _CanaryGh([], jobs, by_sha=by_sha))["ranOn"] == merge


def test_no_commit_on_a_canary_path_refuses_without_calling_github(tmp_path):
    head = canary_repo(tmp_path, touching=False)
    gh = _CanaryGh([{"id": 1}], {1: [job("success")]})
    result = preflight.canary_status(tmp_path, head, gh)
    assert result == {"commit": None, "passed": False, "error": "no commit touches a canary path"}
    assert gh.calls == []


class _ChecksGh:
    def __init__(self, runs):
        self.runs, self.seen = runs, None

    def paged(self, path, key=None, params=None, limit=20):
        self.seen = (path, key)
        return self.runs


def test_check_conclusions_reads_every_page_and_keeps_the_latest_run_of_each_name():
    gh = _ChecksGh([
        {"name": "check", "conclusion": "failure", "completed_at": "2027-01-01T00:00:00Z"},
        {"name": "check", "conclusion": "success", "completed_at": "2027-01-01T01:00:00Z"},
        {"name": "checks", "conclusion": "success", "completed_at": "2027-01-01T00:30:00Z"},
    ])
    assert preflight.check_conclusions(gh, "e" * 40) == {"check": "success", "checks": "success"}
    assert gh.seen == (f"/repos/{{repo}}/commits/{'e' * 40}/check-runs", "check_runs")


# ---- changed lines that look like diff headers --------------------------------------------------


def test_classify_commit_sees_changed_lines_that_start_like_diff_headers(tmp_path):
    git(tmp_path, "init", "-q")
    (tmp_path / "agents.manifest.json").write_text('{\n  "artifactVersion": "v1.0.1",\n  "agents": []\n}\n')
    (tmp_path / "onboarding.yaml").write_text("  ArtifactVersion:\n    Type: String\n    Default: v1.0.1\n--- old\n")
    commit_all(tmp_path, "base")
    (tmp_path / "agents.manifest.json").write_text('{\n  "artifactVersion": "v1.0.2",\n  "agents": []\n}\n')
    (tmp_path / "onboarding.yaml").write_text("  ArtifactVersion:\n    Type: String\n    Default: v1.0.2\n++extra: 1\n")
    commit_all(tmp_path, "release: v1.0.2")
    c = preflight.classify_commit(tmp_path, git(tmp_path, "rev-parse", "HEAD"), "v1.0.2", ["onboarding.yaml"])
    assert c["changesVersion"] is True
    assert c["disallowed"] == ["onboarding.yaml: '--- old'", "onboarding.yaml: '++extra: 1'"]


def _dashboard_release_commit(tmp_path, also_change=None):
    """A repo whose base commit holds the real dashboard template at the manifest's version, and whose
    release commit bumps it to v9.9.9 the way make sync-agents does (gen_template_version), plus, when
    given, one more line. Returns (template path, the release commit's classification)."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("gen_template_version", REPO / "tools/manifest/gen_template_version.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    path = "cloudformation/opsybots-dashboard.yaml"
    real = (REPO / path).read_text()
    old = json.loads((REPO / "agents.manifest.json").read_text())["artifactVersion"]
    git(tmp_path, "init", "-q")
    (tmp_path / path).parent.mkdir(parents=True)
    (tmp_path / "agents.manifest.json").write_text(f'{{\n  "artifactVersion": "{old}",\n  "agents": []\n}}\n')
    (tmp_path / path).write_text(gen.render_template_version(real, old))
    commit_all(tmp_path, "base")
    (tmp_path / "agents.manifest.json").write_text('{\n  "artifactVersion": "v9.9.9",\n  "agents": []\n}\n')
    bumped = gen.render_template_version(real, "v9.9.9")
    (tmp_path / path).write_text(bumped + (also_change or ""))
    commit_all(tmp_path, "release: v9.9.9")
    head = git(tmp_path, "rev-parse", "HEAD")
    return path, head, preflight.classify_commit(tmp_path, head, "v9.9.9", [path])


def test_a_dashboard_template_release_commit_changes_exactly_the_four_lines_r6_admits(tmp_path):
    path, head, c = _dashboard_release_commit(tmp_path)
    changed = preflight._changed_lines(tmp_path, head, path)
    assert len(changed) == 8, changed  # the four per-release lines, each removed and added
    assert all(preflight.template_line_allowed(line) for line in changed)
    assert c["changesVersion"] is True and c["disallowed"] == []
    assert preflight.template_version((tmp_path / path).read_text()) == "v9.9.9"


def test_a_dashboard_template_release_commit_that_changes_any_other_line_is_disallowed(tmp_path):
    path, _, c = _dashboard_release_commit(tmp_path, also_change="      Handler: lambda-install.handler\n")
    assert c["disallowed"] == [f"{path}: '      Handler: lambda-install.handler'"]


# ---- the GITHUB_OUTPUT and step summary lines ---------------------------------------------------


def test_write_outputs_writes_each_key_on_its_own_line_and_one_json_document(tmp_path, monkeypatch, capsys):
    gh_out, summary = tmp_path / "out", tmp_path / "summary"
    monkeypatch.setenv("GITHUB_OUTPUT", str(gh_out))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    out = preflight.evaluate(patch_facts(), dry_run=False)
    preflight.write_outputs(out)
    lines = gh_out.read_text().splitlines()
    assert all("=" in line for line in lines)
    pairs = dict(line.split("=", 1) for line in lines)
    assert set(pairs) == set(out.outputs) | {"outputs_json"}
    assert pairs["version"] == "v1.0.2" and pairs["line"] == "1.0" and pairs["kind"] == "security"
    assert pairs["starts_line"] == "false" and pairs["carry_forward"] == "true"
    assert pairs["dry_run"] == "false"
    assert pairs["regions"] == json.dumps(REGIONS) and pairs["advisories"] == json.dumps(["OPSYBOTS-2027-002"])
    assert "\n" not in pairs["outputs_json"] and " " not in pairs["outputs_json"]
    assert json.loads(pairs["outputs_json"]) == out.outputs
    assert "### preflight v1.0.2" in summary.read_text()
    assert "### preflight v1.0.2" in capsys.readouterr().out


def test_write_outputs_lists_refusals_and_writes_nothing_without_the_github_files(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    out = preflight.evaluate(mutate(feature_facts, actorId="1"), dry_run=False)
    preflight.write_outputs(out)
    assert "- REFUSED R1c:" in capsys.readouterr().out


# ---- gather, on a throwaway repository and a fake GitHub ----------------------------------------


DASHBOARD_TITLE = "OpsyBots Dashboard License"  # the registered title (test_license.py pins it)


def release_repo(repo, version, line, first_on, extra_templates=()):
    git(repo, "init", "-q")
    files = {
        "agents.manifest.json": json.dumps({"artifactVersion": version, "homeRegions": REGIONS, "agents": []}, indent=2) + "\n",
        "cloudformation/t.yaml": f"Parameters:\n  ArtifactVersion:\n    Type: String\n    Default: {version}\n",
        "tools/dashboard/lib/license/release-line.ts": f'export const RELEASE_LINE: ReleaseLine = {{ line: "{line}", firstReleasedOn: "{first_on}" }};\n',
        ".github/workflows/agents-canary.yml": CANARY_WORKFLOW,
        "tools/manifest/check_agents.py": 'print("check-agents OK (offline)")\n',
        "tools/export-public/leak-scan.sh": "exit 0\n",
        "agents/a.py": "x = 1\n",
        "LICENSE": "Business Source License 1.1\n\nParameters\n",
        "tools/dashboard/LICENSE": f"{DASHBOARD_TITLE}\n\nTerms\n",
    }
    files.update({t: "Resources: {}\n" for t in extra_templates})
    for rel, text in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)


class _GatherGh:
    """Every GitHub read gather makes, answered from fixtures."""

    def __init__(self, head, refs_error=None):
        self.head, self.refs_error = head, refs_error

    def get(self, path, params=None):
        if path.endswith("/pulls"):
            return [{"number": 7, "merged_at": "2027-03-01T00:00:00Z", "base": {"ref": "main"}, "head": {"sha": "f" * 40}}]
        if path.endswith("/runs"):
            return {"workflow_runs": [{"id": 1}]}
        raise AssertionError(path)

    def paged(self, path, key=None, params=None, limit=20):
        if path.endswith("/git/matching-refs/heads/release/"):
            assert key is None  # this endpoint returns a JSON list
            if self.refs_error:
                raise preflight.GitHubError(self.refs_error)
            return [{"ref": "refs/heads/release/1.0"}]
        if path.endswith("/pulls"):
            return [{"number": 5, "merged_at": "2027-03-01T00:00:00Z", "merge_commit_sha": self.head, "head": {"sha": "f" * 40}}]
        if path.endswith("/check-runs"):
            return [{"name": n, "conclusion": "success", "completed_at": "2027-03-01T00:00:00Z"} for n in ("check", "checks")]
        if path.endswith("/jobs"):
            return [job("success")]
        raise AssertionError(path)


def published_https(url):
    if url.endswith("/releases/index.json"):
        return copy.deepcopy(PUBLISHED)
    if url.endswith("/releases/v1.0.0.json"):
        return {"version": "v1.0.0", "releasedOn": "2027-01-15"}
    return {"error": f"unexpected {url}"}


def test_gather_then_evaluate_passes_a_correct_patch(tmp_path, monkeypatch, release_identity):
    # A releaser that is not the one the fixture defaults to, so the test fails unless gather() reads
    # the identity file (a hard-coded id would not be 42) and R1c compares the actor with that.
    release_identity.write_text(
        json.dumps({"schema": 1, "repository": "example-owner/example-repo", "releaserId": 42, "operatorProfile": "example-profile"})
    )
    monkeypatch.setattr(preflight, "_https_json", published_https)
    release_repo(tmp_path, "v1.0.1", "1.0", "2027-01-15")
    commit_all(tmp_path, "base")
    git(tmp_path, "tag", "v1.0.1")
    git(tmp_path, "checkout", "-q", "-b", "mainline")
    (tmp_path / "fix.py").write_text("y = 2\n")
    commit_all(tmp_path, "fix: a thing")
    fix = git(tmp_path, "rev-parse", "HEAD")
    git(tmp_path, "checkout", "-q", "-b", "release/1.0", "v1.0.1")
    git(tmp_path, "-c", "user.email=x@example.com", "-c", "user.name=x", "cherry-pick", "-x", fix)
    git(tmp_path, "update-ref", "refs/remotes/origin/main", fix)
    release_repo(tmp_path, "v1.0.2", "1.0", "2027-01-15")
    (tmp_path / "docs" / "releases").mkdir(parents=True)
    (tmp_path / "docs" / "releases" / "v1.0.2.md").write_text(SECURITY_NOTES)
    commit_all(tmp_path, "release: v1.0.2")
    head = git(tmp_path, "rev-parse", "HEAD")
    env = {"GITHUB_SHA": head, "GITHUB_REF": "refs/heads/release/1.0", "GITHUB_ACTOR_ID": "42"}
    facts = preflight.gather(tmp_path, env, _GatherGh(head))
    assert facts["releaserId"] == "42"
    assert facts["license"] == {"spdx": "BUSL-1.1"}
    assert [c["changesVersion"] for c in facts["patchCommits"]] == [False, True]
    assert facts["citedReachable"] == {fix: True} and facts["originMain"] is True
    assert facts["templateDefaults"] == {"cloudformation/t.yaml": "v1.0.2"}
    assert facts["releaseLine"] == {"line": "1.0", "firstReleasedOn": "2027-01-15"}
    assert facts["mergedPr"] == {"number": 5, "checks": {"check": "success", "checks": "success"}}
    assert facts["checkAgents"]["ok"] is True and facts["notes"]["leakScanOk"] is True
    out = preflight.evaluate(facts, dry_run=False)
    assert out.refusals == [] and out.outputs["version"] == "v1.0.2"


def test_gather_records_what_it_could_not_read_for_a_line_start(tmp_path, monkeypatch):
    monkeypatch.setattr(preflight, "_https_json", published_https)
    release_repo(tmp_path, "v1.1.0", "1.1", "2027-04-01", extra_templates=["cloudformation/other.yaml"])
    (tmp_path / "tools/dashboard/lib/license/release-line.ts").write_text("export const RELEASE_LINE = 1;\n")
    commit_all(tmp_path, "the line")
    (tmp_path / "docs.md").write_text("later\n")
    commit_all(tmp_path, "docs only")
    head = git(tmp_path, "rev-parse", "HEAD")
    env = {"GITHUB_SHA": head, "GITHUB_REF": "refs/heads/main", "GITHUB_ACTOR_ID": "1034048"}
    facts = preflight.gather(tmp_path, env, _GatherGh(head, refs_error="GET /refs: HTTP 403: forbidden"))
    assert facts["releaseBranches"] == {"error": "GET /refs: HTTP 403: forbidden"}
    assert facts["releaseLine"] == {"error": "tools/dashboard/lib/license/release-line.ts: RELEASE_LINE not found"}
    assert facts["templateDefaults"] == {"cloudformation/other.yaml": None, "cloudformation/t.yaml": "v1.1.0"}
    assert facts["mergedPr"]["number"] == 7
    canary_commit = git(tmp_path, "rev-parse", "HEAD~1")
    assert facts["canary"] == {"commit": canary_commit, "passed": True, "ranOn": canary_commit}
    refused = rules(preflight.evaluate(facts, dry_run=False))
    assert "R2d" in refused and refused.count("R3") == 2


# ---- the release branch list ----------------------------------------------------------------------


class _Resp:
    """What urlopen returns: a JSON body and, when there is a next page, its Link header."""

    def __init__(self, body, link=""):
        self.body, self.headers = json.dumps(body).encode(), ({"Link": link} if link else {})

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_release_branches_reads_every_page_so_a_branch_on_page_two_refuses_r2d():
    first = [{"ref": f"refs/heads/release/0.{i}"} for i in range(1, 101)]
    second = [{"ref": "refs/heads/release/1.1"}]
    next_url = "https://api.github.com/repos/o/r/git/matching-refs/heads/release/?per_page=100&page=2"
    answers, requested = [_Resp(first, f'<{next_url}>; rel="next"'), _Resp(second)], []

    def opener(req, timeout):
        requested.append(req.full_url)
        return answers.pop(0)

    branches = preflight.release_branches(preflight.GitHub("o/r", "tok", opener=opener))
    assert len(branches) == 101 and "release/1.1" in branches
    assert len(requested) == 2 and requested[1] == next_url
    assert rules(preflight.evaluate(mutate(feature_facts, releaseBranches=branches), dry_run=False)) == ["R2d"]


def test_release_branches_keeps_the_error_shape_when_github_cannot_be_read():
    def opener(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 403, "forbidden", {}, io.BytesIO(b"no access"))

    branches = preflight.release_branches(preflight.GitHub("o/r", "tok", opener=opener))
    assert list(branches) == ["error"] and "HTTP 403" in branches["error"]
    out = preflight.evaluate(mutate(feature_facts, releaseBranches=branches), dry_run=False)
    assert rules(out) == ["R2d"] and out.refusals[0][1].startswith("cannot read release branches: ")


# ---- R8, the licence ------------------------------------------------------------------------------


def test_r8a_refuses_v1_or_later_without_bsl():
    out = preflight.evaluate(mutate(feature_facts, license={"spdx": "Apache-2.0"}), dry_run=False)
    assert "R8a" in rules(out)


def test_r8a_refuses_in_a_dry_run_too():
    out = preflight.evaluate(mutate(feature_facts, license={"spdx": "Apache-2.0"}), dry_run=True)
    assert "R8a" in rules(out)


def test_r8a_refuses_an_unreadable_license():
    out = preflight.evaluate(mutate(feature_facts, license={"error": "LICENSE begins 'MIT License'"}), dry_run=False)
    assert "R8a" in rules(out)


BSL = {"spdx": "BUSL-1.1"}
NO_DASHBOARD_LICENSE = {"error": "tools/dashboard/LICENSE does not exist"}
DASHBOARD_LICENSE = {"spdx": "LicenseRef-Opsybots-Commercial"}


@pytest.mark.parametrize(
    "version,lic,dashboard_lic,expected",
    [
        ("v0.99.0", {"spdx": "Apache-2.0"}, NO_DASHBOARD_LICENSE, []),
        ("v0.38.0", BSL, NO_DASHBOARD_LICENSE, []),
        ("v0.39.0", BSL, NO_DASHBOARD_LICENSE, []),
        ("v0.43.0", BSL, NO_DASHBOARD_LICENSE, []),
        ("v1.0.0", BSL, NO_DASHBOARD_LICENSE, ["R8b"]),
        ("v1.0.0", BSL, {"spdx": "BUSL-1.1"}, ["R8b"]),
        ("v1.0.0", BSL, DASHBOARD_LICENSE, []),
        ("v1.0.0", {"spdx": "Apache-2.0"}, DASHBOARD_LICENSE, ["R8a"]),
        ("v1.0.0", {"spdx": "Apache-2.0"}, NO_DASHBOARD_LICENSE, ["R8a", "R8b"]),
    ],
)
def test_license_refusals(version, lic, dashboard_lic, expected):
    assert [r for r, _ in preflight.license_refusals(Version.parse(version), lic, dashboard_lic)] == expected


def test_r8b_says_why_the_dashboard_has_no_license():
    out = preflight.evaluate(mutate(feature_facts, dashboardLicense=NO_DASHBOARD_LICENSE), dry_run=False)
    assert rules(out) == ["R8b"]
    assert out.refusals[0][1] == (
        "v1.1.0 puts the dashboard's bundle in the public buckets, so it needs the dashboard's own licence "
        "in tools/dashboard/LICENSE (tools/dashboard/LICENSE does not exist)"
    )


def test_r8b_names_the_id_it_found_when_it_is_not_the_dashboards():
    out = preflight.evaluate(mutate(feature_facts, dashboardLicense={"spdx": "BUSL-1.1"}), dry_run=False)
    assert rules(out) == ["R8b"]
    assert out.refusals[0][1].endswith("in tools/dashboard/LICENSE (it is BUSL-1.1)")


def test_r8a_says_the_release_is_published_under_the_bsl():
    out = preflight.evaluate(mutate(feature_facts, license={"spdx": "Apache-2.0"}), dry_run=False)
    assert out.refusals[0][1] == "v1.1.0 is published under the Business Source License, and LICENSE is Apache-2.0"


def test_r8b_refuses_in_a_dry_run_too():
    out = preflight.evaluate(mutate(feature_facts, dashboardLicense=NO_DASHBOARD_LICENSE), dry_run=True)
    assert "R8b" in rules(out) and out.reported == []


def test_r8b_refuses_when_the_facts_never_read_the_dashboards_license():
    f = feature_facts()
    del f["dashboardLicense"]
    out = preflight.evaluate(f, dry_run=False)
    assert rules(out) == ["R8b"]
    assert "the dashboard's licence was not read" in out.refusals[0][1]


def test_gather_reads_the_license():
    assert "license" in preflight.gather.__code__.co_names or "license_terms" in preflight.gather.__code__.co_names


def test_gather_reads_the_dashboards_license(tmp_path, monkeypatch):
    monkeypatch.setattr(preflight, "_https_json", published_https)
    release_repo(tmp_path, "v1.1.0", "1.1", "2027-04-01")
    commit_all(tmp_path, "the line")
    head = git(tmp_path, "rev-parse", "HEAD")
    env = {"GITHUB_SHA": head, "GITHUB_REF": "refs/heads/main", "GITHUB_ACTOR_ID": "1034048"}
    assert preflight.gather(tmp_path, env, _GatherGh(head))["dashboardLicense"] == {"spdx": "LicenseRef-Opsybots-Commercial"}
    (tmp_path / "tools/dashboard/LICENSE").unlink()
    commit_all(tmp_path, "no dashboard licence")
    head = git(tmp_path, "rev-parse", "HEAD")
    env["GITHUB_SHA"] = head
    facts = preflight.gather(tmp_path, env, _GatherGh(head))
    assert facts["dashboardLicense"] == {"error": "tools/dashboard/LICENSE does not exist"}
