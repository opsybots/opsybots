# SPDX-License-Identifier: Apache-2.0
"""canary_sign.py against the in-memory S3 and Signer (spec 4.10)."""

import hashlib
import zipfile

import pytest

import canary_sign
from fake_aws import FORMAT, SIGNATURE_FILE, FakeAws
from signing import ReleaseError
from zipwriter import write_zip

BUCKET = "opsybots-agents-prerelease-us-east-1"
PRE = {"profileVersion": "Pre123", "profileVersionArn": "arn:aws:signer:us-east-1:111122223333:/signing-profiles/opsybots_prerelease_1/Pre123"}
REL = {r: {"profileVersion": f"Rel{r}", "profileVersionArn": f"arn:aws:signer:{r}:111122223333:/signing-profiles/opsybots_release_1/Rel{r}"} for r in ("us-east-1", "eu-west-1")}
PROFILES = {"prerelease": {"profileName": "opsybots_prerelease_1", "regions": {"us-east-1": PRE}}, "release": {"profileName": "opsybots_release_1", "regions": REL}}


def fakes():
    by_region = {r: FakeAws({"opsybots_release_1": {"status": "Active", **p}}) for r, p in REL.items()}
    main = FakeAws({"opsybots_prerelease_1": {"status": "Active", **PRE}, "opsybots_release_1": {"status": "Active", **REL["us-east-1"]}})
    # The pre-release bucket exists before the canary runs; the fake, like S3, refuses a write to a
    # bucket it was never given.
    main.create_bucket(BUCKET)
    return main, lambda region: by_region[region]


@pytest.fixture
def build(tmp_path):
    b = tmp_path / "build"
    b.mkdir()
    for agent in ("cost-watchdog", "iam-auditor"):
        src = tmp_path / "src" / agent
        src.mkdir(parents=True)
        (src / "handler.py").write_text(f"# {agent}\n")
        write_zip(src, b / f"{agent}.zip")
        (b / f"{agent}.zip.deps.txt").write_text(f"boto3==1.43.64\n# {agent}\n")
    src = tmp_path / "src" / "first-run"
    src.mkdir(parents=True)
    (src / "index.py").write_text("# first-run\n")
    (b / "functions").mkdir()
    write_zip(src, b / "functions" / "first-run.zip")
    return b


def run(build, out, main, aws_for, templates=None, signed=(), version="v0.36.0-main.abc1234", profiles=PROFILES, home=("us-east-1", "eu-west-1"), functions=("first-run",)):
    canary_sign.sign_build(main, aws_for, build, out, BUCKET, version, profiles,
                           ["cost-watchdog", "iam-auditor"], templates or {"cloudformation/opsybots-onboarding.yaml": "Parameters: {}\n"},
                           set(signed), list(home), FORMAT, functions=list(functions))


def test_each_agent_is_signed_with_the_pre_release_profile_and_keeps_both_hashes(build, tmp_path):
    main, aws_for = fakes()
    out = tmp_path / "out"
    run(build, out, main, aws_for)
    for agent in ("cost-watchdog", "iam-auditor"):
        with zipfile.ZipFile(out / f"{agent}.zip") as zf:
            # The committed format (signature-format.json, probe 1) that the fake signs in.
            assert SIGNATURE_FILE in zf.namelist()
        unsigned = hashlib.sha256((build / f"{agent}.zip").read_bytes()).hexdigest()
        signed = hashlib.sha256((out / f"{agent}.zip").read_bytes()).hexdigest()
        assert (out / f"{agent}.zip.unsigned.sha256").read_text() == f"{unsigned}  {agent}.zip\n"
        assert (out / f"{agent}.zip.sha256").read_text() == f"{signed}  {agent}.zip\n"
        # The build's own dependency list, byte for byte, and each agent's own.
        assert (out / f"{agent}.zip.deps.txt").read_bytes() == (build / f"{agent}.zip.deps.txt").read_bytes()
        assert agent in (out / f"{agent}.zip.deps.txt").read_text()
    assert all(j["profileName"] == "opsybots_prerelease_1" for j in main.jobs.values())
    assert (out / "opsybots-onboarding.yaml").read_text() == "Parameters: {}\n"


def test_each_function_is_signed_like_an_agent_and_kept_under_functions(build, tmp_path):
    main, aws_for = fakes()
    out = tmp_path / "out"
    run(build, out, main, aws_for)
    signed = out / "functions" / "first-run.zip"
    with zipfile.ZipFile(signed) as zf:
        assert SIGNATURE_FILE in zf.namelist()
    unsigned = hashlib.sha256((build / "functions" / "first-run.zip").read_bytes()).hexdigest()
    assert (out / "functions" / "first-run.zip.unsigned.sha256").read_text() == f"{unsigned}  first-run.zip\n"
    assert (out / "functions" / "first-run.zip.sha256").read_text() == f"{hashlib.sha256(signed.read_bytes()).hexdigest()}  first-run.zip\n"
    assert len(main.jobs) == 3 and all(j["profileName"] == "opsybots_prerelease_1" for j in main.jobs.values())


def test_a_function_token_fits_the_limit_at_a_long_canary_version():
    token = canary_sign.canary_token("v10.10.10-main.abc1234", "function-empty-bucket", "f" * 64)
    assert len(token) <= 64


def test_signing_again_for_the_same_commit_reuses_the_staged_build(build, tmp_path):
    main, aws_for = fakes()
    run(build, tmp_path / "one", main, aws_for)
    run(build, tmp_path / "two", main, aws_for)
    # Two agents and the one function, signed once for both runs.
    assert len(main.jobs) == 3
    assert (tmp_path / "one" / "iam-auditor.zip").read_bytes() == (tmp_path / "two" / "iam-auditor.zip").read_bytes()


def test_a_drifted_release_profile_stops_the_canary_before_it_signs(build, tmp_path):
    main, _ = fakes()
    drifted = FakeAws({"opsybots_release_1": {"status": "Active", "profileVersion": "x", "profileVersionArn": "arn:x"}})
    with pytest.raises(ReleaseError, match="pins"):
        run(build, tmp_path / "out", main, lambda region: drifted)
    assert main.jobs == {}


@pytest.mark.parametrize("moved", list(REL), ids=lambda r: f"only-{r}")
def test_a_release_profile_drifted_in_one_region_only_stops_the_canary_before_it_signs(build, tmp_path, moved):
    """Every pinned region is checked, the first and the last alike: only `moved` has moved here."""
    assert list(REL) == ["us-east-1", "eu-west-1"]  # the first pinned region and the last
    main, aws_for = fakes()
    drifted = FakeAws({"opsybots_release_1": {"status": "Active", "profileVersion": "x", "profileVersionArn": "arn:x"}})
    with pytest.raises(ReleaseError, match=rf"opsybots_release_1 in {moved} is at .* pins"):
        run(build, tmp_path / "out", main, lambda region: drifted if region == moved else aws_for(region))
    assert main.jobs == {} and main.writes == []


@pytest.mark.parametrize("field", ["profileVersion", "profileVersionArn"])
def test_a_drifted_pre_release_profile_stops_the_canary_before_it_signs(build, tmp_path, field):
    main, aws_for = fakes()
    main.profiles["opsybots_prerelease_1"][field] = "drifted"
    with pytest.raises(ReleaseError, match=r"opsybots_prerelease_1 in us-east-1 is at .* pins"):
        run(build, tmp_path / "out", main, aws_for)
    assert main.jobs == {} and main.writes == []


def test_a_home_region_with_no_pinned_release_profile_stops_the_canary_before_it_stages_anything(build, tmp_path):
    main, aws_for = fakes()
    with pytest.raises(ReleaseError, match=r"home region\(s\) \['ap-northeast-1', 'ap-southeast-2'\]"):
        run(build, tmp_path / "out", main, aws_for, home=("us-east-1", "eu-west-1", "ap-southeast-2", "ap-northeast-1"))
    assert main.jobs == {} and main.writes == []
    assert not (tmp_path / "out").exists()


def test_the_same_build_signed_under_two_versions_is_staged_and_signed_under_each(build, tmp_path):
    main, aws_for = fakes()
    versions = ["v0.36.0-main.abc1234", "v0.36.0-main.def5678"]
    for i, version in enumerate(versions):
        run(build, tmp_path / f"out{i}", main, aws_for, version=version)
    assert len(main.jobs) == 6
    staged = {key for _, key in main.writes if key.startswith("staging/")}
    assert staged == {f"staging/{v}/{a}.zip" for v in versions for a in ("cost-watchdog", "iam-auditor")} | {
        f"staging/{v}/function/first-run.zip" for v in versions
    }
    for v in versions:
        # Each agent's and the function's own signed object.
        assert len({key for _, key in main.writes if key.startswith(f"signed/{v}/")}) == 3


def test_a_revoked_signature_stops_the_canary_before_it_writes_a_signed_zip(build, tmp_path):
    main, aws_for = fakes()
    main.job_overrides = {"revocationRecord": {"reason": "key compromise"}}
    with pytest.raises(ReleaseError, match="revoked"):
        run(build, tmp_path / "out", main, aws_for)
    assert not (tmp_path / "out" / "cost-watchdog.zip").exists()


def test_a_listed_template_is_rendered_with_the_pinned_release_versions(build, tmp_path):
    main, aws_for = fakes()
    text = "Mappings:\n  RegionToSigningProfile:\n" + "".join(
        f"    {r}:\n      ProfileVersionArn: arn:aws:signer:{r}:000000000000:/signing-profiles/placeholder/placeholder\n" for r in ("us-east-1", "eu-west-1")
    )
    run(build, tmp_path / "out", main, aws_for, {"cloudformation/x.yaml": text}, ["cloudformation/x.yaml"])
    assert REL["eu-west-1"]["profileVersionArn"] in (tmp_path / "out" / "x.yaml").read_text()


@pytest.mark.parametrize(("length", "refused"), [(26, False), (27, True)], ids=["64-characters", "65-characters"])
def test_a_signing_token_longer_than_64_characters_stops_the_canary_before_it_stages_anything(build, tmp_path, length, refused):
    """v0.36.0-main.abc1234, an agent id of `length` and 16 hex, joined by dashes: 64 or 65 characters.
    The long agent comes second, so a check made only as each agent is signed would already have
    staged and signed the first."""
    long_agent = "a" * length
    src = tmp_path / "src" / long_agent
    src.mkdir(parents=True)
    (src / "handler.py").write_text("# long\n")
    write_zip(src, build / f"{long_agent}.zip")
    (build / f"{long_agent}.zip.deps.txt").write_text("boto3==1.43.64\n")
    main, aws_for = fakes()
    version = "v0.36.0-main.abc1234"

    def sign():
        canary_sign.sign_build(main, aws_for, build, tmp_path / "out", BUCKET, version, PROFILES, ["cost-watchdog", long_agent],
                               {"cloudformation/opsybots-onboarding.yaml": "Parameters: {}\n"}, set(), ["us-east-1", "eu-west-1"], FORMAT)

    if refused:
        with pytest.raises(ReleaseError, match="is longer than 64 characters"):
            sign()
        assert main.jobs == {} and main.writes == [] and not (tmp_path / "out").exists()
    else:
        sign()
        assert sorted(len(token) for token in main.tokens) == [len(f"{version}-cost-watchdog-") + 16, 64]


@pytest.mark.parametrize(("length", "refused"), [(17, False), (18, True)], ids=["64-characters", "65-characters"])
def test_a_function_signing_token_longer_than_64_characters_stops_the_canary_before_it_stages_anything(build, tmp_path, length, refused):
    """v0.36.0-main.abc1234, function-<name> of `length` and 16 hex, joined by dashes: 64 or 65
    characters. The long function comes after the agents and the first function, so a check made only as
    each artifact is signed would already have staged and signed them."""
    long_function = "f" * length
    src = tmp_path / "src" / long_function
    src.mkdir(parents=True)
    (src / "index.py").write_text("# long\n")
    write_zip(src, build / "functions" / f"{long_function}.zip")
    main, aws_for = fakes()
    out = tmp_path / "out"

    def sign():
        run(build, out, main, aws_for, functions=("first-run", long_function))

    if refused:
        with pytest.raises(ReleaseError, match="is longer than 64 characters"):
            sign()
        assert main.jobs == {} and main.writes == [] and not out.exists()
    else:
        sign()
        assert max(len(token) for token in main.tokens) == 64


def test_record_hashes_writes_each_agents_unsigned_hash(tmp_path):
    record = {"artifacts": [
        {"name": "cost-watchdog", "kind": "agent", "unsignedSha256": "u1"},
        {"name": "opsybots-onboarding.yaml", "kind": "template", "unsignedSha256": "t"},
    ]}
    assert canary_sign.record_hashes(record, tmp_path) == ["cost-watchdog"]
    assert (tmp_path / "cost-watchdog.zip.unsigned.sha256").read_text() == "u1  cost-watchdog.zip\n"
