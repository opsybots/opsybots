# SPDX-License-Identifier: Apache-2.0
"""The main-branch canary's signing step (customer-edition release engineering spec 4.10).

    canary_sign.py sign --build <dir> --digest <sha256> --out <dir> --bucket <pre-release bucket>
                        --version <vX.Y.Z-main.sha7> [--profile <aws profile>]
    canary_sign.py record-hashes --record <releases/vX.Y.Z.json> --out <dir>

`sign` checks the build is the one the canary's build job reported (digest and file list), then
signs every agent zip and every function zip (the agents template's own, customer-edition install
package spec 4.5) with the pre-release profile at its pinned version (staging/<version>/ and
signed/<version>/ in the pre-release bucket, which is versioned and in the profile's region), checks
each signed zip against its unsigned build, and writes <out>/<agent>.zip, .zip.sha256 (the signed
zip's hash), .zip.unsigned.sha256 (the unsigned build's, which change detection compares, so signing
does not make every merge smoke all ten agents) and .zip.deps.txt, and the same three files for each
function under <out>/functions/. It also renders every published template as release.yml does, from
the pinned release versions, each checked against Signer.

No customer template trusts the pre-release profile; the SCP and the guardrails keep it to the
canary role, and the alarm emails the canary role signing with anything else.

`record-hashes` turns a published version's release record into .zip.unsigned.sha256 sidecars, for
comparing a merge with a published version our reference install runs.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import layout  # noqa: E402
import render as render_mod  # noqa: E402
from awscli import Aws  # noqa: E402
from publish import check_build  # noqa: E402
from signing import ReleaseError, bounded_token, check_profile, sha256, stage_and_sign  # noqa: E402
from verify_artifact import load_format  # noqa: E402

REPO = HERE.parents[1]
PROFILES_FILE = REPO / ".github" / "release" / "signing-profiles.json"
CANARY_REGION = "us-east-1"
# The canary's version names the commit it signs: the tag's X.Y.Z, then the first seven hex of HEAD.
# [0-9], not \d: \d also matches other scripts' digits, and the version becomes a bucket path.
VERSION = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+-main\.[0-9a-f]{7}")


def check_version(version: str, head: str) -> None:
    """The version becomes a path in the pre-release bucket, and names the commit the templates are
    read from, so it must be well formed and must be that commit."""
    if not VERSION.fullmatch(version):
        raise ReleaseError(f"{version!r} is not a canary version (vX.Y.Z-main.<first 7 hex of the commit>)")
    if not head.startswith(version[-7:]):
        raise ReleaseError(f"{version} names commit {version[-7:]}, but the templates are read from {head}")


def canary_token(version: str, artifact: str, unsigned_sha256: str) -> str:
    """The canary signing job's client token: the canary version (which names the commit), the
    artifact (an agent id, or function-<name>) and the first 16 hex of its unsigned build, at most
    signing.TOKEN_LIMIT characters. The longest today, function-empty-bucket's at a version like
    v10.10.10-main.abc1234, is 61."""
    return bounded_token(f"{version}-{artifact}-{unsigned_sha256[:16]}")


def sign_build(aws, aws_for, build: Path, out: Path, bucket: str, version: str, profiles: dict, agents: list[str], templates: dict[str, str], signed_templates: set[str], home_regions: list[str], fmt: dict, functions: list[str] = ()) -> None:
    pre = profiles["prerelease"]
    pinned = pre["regions"][CANARY_REGION]
    release = profiles["release"]
    unpinned = sorted(set(home_regions) - set(release["regions"]))
    if unpinned:
        raise ReleaseError(f".github/release/signing-profiles.json pins no release profile version for home region(s) {unpinned}")
    # (label, unsigned build, staging key, signed prefix, output path), agents then functions. The
    # functions are the agents template's own (customer-edition E spec 4.5); once the template enforces
    # signing the canary's stack refuses them unsigned.
    items = [(a, build / f"{a}.zip", f"{layout.STAGING_PREFIX}/{version}/{a}.zip", f"{layout.SIGNED_PREFIX}/{version}/{a}-", out / f"{a}.zip") for a in agents]
    items += [
        (f"function-{n}", build / "functions" / f"{n}.zip", f"{layout.STAGING_PREFIX}/{version}/function/{n}.zip",
         f"{layout.SIGNED_PREFIX}/{version}/function/{n}-", out / "functions" / f"{n}.zip")
        for n in functions
    ]
    # Every token before the first write, so an over-long one stops the canary before it stages anything.
    unsigned_sha = {label: sha256(src) for label, src, *_ in items}
    tokens = {label: canary_token(version, label, unsigned_sha[label]) for label, *_ in items}
    check_profile(aws, pre["profileName"], pinned, CANARY_REGION)
    for region, p in release["regions"].items():
        check_profile(aws_for(region), release["profileName"], p, region)
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for label, unsigned, staging_key, dest_prefix, target in items:
            _, signed = stage_and_sign(
                aws,
                profile=pre["profileName"],
                pinned_version=pinned["profileVersion"],
                bucket=bucket,
                staging_key=staging_key,
                unsigned=unsigned,
                dest_prefix=dest_prefix,
                token=tokens[label],
                fmt=fmt,
                work=work,
                label=label,
            )
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(signed, target)
            (target.parent / f"{target.name}.sha256").write_text(f"{sha256(target)}  {target.name}\n", encoding="utf-8")
            (target.parent / f"{target.name}.unsigned.sha256").write_text(f"{unsigned_sha[label]}  {target.name}\n", encoding="utf-8")
        for agent in agents:
            shutil.copyfile(build / f"{agent}.zip.deps.txt", out / f"{agent}.zip.deps.txt")
    versions = {r: p["profileVersionArn"] for r, p in release["regions"].items()}
    for path, text in templates.items():
        rendered = render_mod.render(path, text, path in signed_templates, home_regions, versions)
        (out / Path(path).name).write_text(rendered, encoding="utf-8")


def record_hashes(record: dict, out: Path) -> list[str]:
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for art in record["artifacts"]:
        if art["kind"] != "agent":
            continue
        (out / f"{art['name']}.zip.unsigned.sha256").write_text(f"{art['unsignedSha256']}  {art['name']}.zip\n", encoding="utf-8")
        written.append(art["name"])
    return written


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="The main-branch canary's signing step.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign")
    s.add_argument("--build", required=True, type=Path)
    s.add_argument("--digest", required=True)
    s.add_argument("--out", required=True, type=Path)
    s.add_argument("--bucket", required=True)
    s.add_argument("--version", required=True)
    s.add_argument("--profile")
    r = sub.add_parser("record-hashes")
    r.add_argument("--record", required=True, type=Path)
    r.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    if args.cmd == "record-hashes":
        names = record_hashes(json.loads(args.record.read_text(encoding="utf-8")), args.out)
        print(f"{len(names)} unsigned hashes from {args.record}")
        return 0
    head = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True, encoding="utf-8", check=True).stdout.strip()
    check_version(args.version, head)
    check_build(args.build, args.digest, layout.expected_build_files(REPO)["agents"])
    manifest = json.loads((REPO / "agents.manifest.json").read_text(encoding="utf-8"))
    templates = {
        p: subprocess.run(["git", "-C", str(REPO), "show", f"{head}:{p}"], capture_output=True, text=True, encoding="utf-8", check=True).stdout
        for p in layout.published_templates(REPO, head)
    }
    sign_build(
        Aws(CANARY_REGION, args.profile),
        lambda region: Aws(region, args.profile),
        args.build,
        args.out,
        args.bucket,
        args.version,
        json.loads(PROFILES_FILE.read_text(encoding="utf-8")),
        layout.agent_ids(REPO),
        templates,
        set(manifest.get("signedTemplates", [])),
        manifest["homeRegions"],
        load_format(),
        functions=layout.function_names(REPO),
    )
    print(f"signed {len(layout.agent_ids(REPO))} agents and {len(layout.function_names(REPO))} functions as {args.version}; rendered {len(templates)} templates")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
