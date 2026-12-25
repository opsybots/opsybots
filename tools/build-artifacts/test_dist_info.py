# SPDX-License-Identifier: Apache-2.0
"""build_artifacts.distributions, the <agent>.zip.dist-info.json sidecar the agent SBOMs read
(customer-edition release engineering spec 4.7). No network: a fake staged tree."""

import io
import json
import re
import subprocess
import zipfile
from pathlib import Path

import pytest

import build_artifacts as ba


def dist(stage, name, version, metadata_extra="", wheel_tags=("py3-none-any",)):
    d = stage / f"{name.replace('-', '_')}-{version}.dist-info"
    d.mkdir(parents=True)
    (d / "METADATA").write_text(f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n{metadata_extra}\nbody\n")
    (d / "WHEEL").write_text("Wheel-Version: 1.0\n" + "".join(f"Tag: {t}\n" for t in wheel_tags))


def test_reads_name_version_licence_requirements_and_tags(tmp_path):
    dist(tmp_path, "botocore", "1.43.64", "License: Apache License 2.0\nRequires-Dist: urllib3<3,>=1.25.4\nClassifier: License :: OSI Approved :: Apache Software License")
    dist(tmp_path, "pydantic-core", "2.33.0", "License-Expression: MIT", ("cp312-cp312-manylinux_2_17_x86_64", "cp312-cp312-manylinux2014_x86_64"))
    (tmp_path / "botocore").mkdir()
    got = ba.distributions(tmp_path)
    assert [d["name"] for d in got] == ["botocore", "pydantic-core"]
    assert got[0]["license"] == "Apache License 2.0"
    assert got[0]["licenseClassifiers"] == ["License :: OSI Approved :: Apache Software License"]
    assert got[0]["requires"] == ["urllib3<3,>=1.25.4"]
    assert got[1]["licenseExpression"] == "MIT"
    assert got[1]["wheelTags"] == ["cp312-cp312-manylinux_2_17_x86_64", "cp312-cp312-manylinux2014_x86_64"]


def test_a_whole_licence_text_is_not_recorded_as_a_name(tmp_path):
    dist(tmp_path, "x", "1.0", "License: " + "Permission is hereby granted " * 10)
    assert ba.distributions(tmp_path)[0]["license"] is None


def test_every_guard_branch_in_distributions(tmp_path):
    # "Zeta" sorts after "alpha-lib" only case-insensitively; a case-sensitive sort puts it first.
    # Its two licence classifiers are given out of order, and its Programming Language classifier
    # is not a licence, so it must be left out.
    dist(tmp_path, "Zeta", "3.0", "License: MIT\nClassifier: License :: OSI Approved :: MIT License\nClassifier: Programming Language :: Python :: 3.12\nClassifier: License :: OSI Approved :: Apache Software License")
    # A short licence value that runs onto a continuation line is not a licence name.
    dist(tmp_path, "alpha-lib", "1.0", "License: Permissive\n  licence, see the LICENSE file")
    # The legacy placeholder is no licence, in any case, but its classifiers still count.
    dist(tmp_path, "gamma", "0.5", "License: UNKNOWN\nClassifier: License :: OSI Approved :: BSD License")
    dist(tmp_path, "delta", "2.0", "License:   unknown   ")
    # A plain file named like a dist-info is skipped, not read.
    (tmp_path / "stray-0.1.dist-info").write_text("a file, not a directory")

    got = ba.distributions(tmp_path)
    assert [d["name"] for d in got] == ["alpha-lib", "delta", "gamma", "Zeta"]
    by_name = {d["name"]: d for d in got}
    assert by_name["Zeta"]["license"] == "MIT"
    assert by_name["Zeta"]["licenseClassifiers"] == [
        "License :: OSI Approved :: Apache Software License",
        "License :: OSI Approved :: MIT License",
    ]
    assert by_name["alpha-lib"]["license"] is None
    assert by_name["gamma"]["license"] is None
    assert by_name["gamma"]["licenseClassifiers"] == ["License :: OSI Approved :: BSD License"]
    assert by_name["delta"]["license"] is None

    # Without a Version the distribution cannot be identified, so the whole tree is refused.
    broken = tmp_path / "broken"
    (broken / "nover-1.0.dist-info").mkdir(parents=True)
    (broken / "nover-1.0.dist-info" / "METADATA").write_text("Metadata-Version: 2.4\nName: nover\n\nbody\n")
    (broken / "nover-1.0.dist-info" / "WHEEL").write_text("Wheel-Version: 1.0\n")
    with pytest.raises(ValueError, match=re.escape("nover-1.0.dist-info: METADATA lacks Name or Version")):
        ba.distributions(broken)


@pytest.mark.parametrize(
    "metadata",
    ["Metadata-Version: 2.4\nVersion: 1.0\n\nbody\n", "Metadata-Version: 2.4\nName: nover\n\nbody\n"],
    ids=["no-name", "no-version"],
)
def test_a_dist_without_name_or_version_is_refused(tmp_path, metadata):
    d = tmp_path / "nover-1.0.dist-info"
    d.mkdir()
    (d / "METADATA").write_text(metadata)
    (d / "WHEEL").write_text("Wheel-Version: 1.0\n")
    with pytest.raises(ValueError, match=re.escape("nover-1.0.dist-info: METADATA lacks Name or Version")):
        ba.distributions(tmp_path)


def _normal(name):
    """PEP 503 normalisation, so deps.txt's "pydantic_core" matches METADATA's "pydantic-core"."""
    return re.sub(r"[-_.]+", "-", name).lower()


def test_build_one_writes_the_sidecar_end_to_end(tmp_path, monkeypatch):
    real_run = subprocess.run

    def fake_install(args, check=True, **kw):
        if args[:3] != ["uv", "pip", "install"]:
            return real_run(args, check=check, **kw)
        stage = Path(args[args.index("--target") + 1])
        wheel = ("py3-none-any",)
        for name, version, extra, tags in [
            ("botocore", "1.0", "License: Apache-2.0\nRequires-Dist: urllib3>=1", wheel),
            ("mcp", "1.27.2", "License: MIT", wheel),
            ("pydantic-core", "2.0", "License-Expression: MIT", ("cp312-cp312-manylinux_2_17_x86_64", "cp312-cp312-manylinux2014_x86_64")),
        ]:
            dist(stage, name, version, extra, tags)
            pkg = name.replace("-", "_")
            (stage / pkg).mkdir()
            (stage / pkg / "__init__.py").write_text("")
            # Every installer writes RECORD, and the prune reads it to learn what to remove.
            info = f"{pkg}-{version}.dist-info"
            (stage / info / "RECORD").write_text(
                "".join(f"{p},,\n" for p in (f"{pkg}/__init__.py", f"{info}/METADATA", f"{info}/WHEEL", f"{info}/RECORD"))
            )
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(ba.subprocess, "run", fake_install)
    monkeypatch.setattr(ba, "DIST", tmp_path / "dist")
    runs = []
    for _ in range(2):
        zip_path = ba.build_one("cost-watchdog", "cost_watchdog")
        runs.append(
            {
                "zip": zip_path.read_bytes(),
                "sidecar": (ba.DIST / "cost-watchdog.zip.dist-info.json").read_bytes(),
                "deps": (ba.DIST / "cost-watchdog.zip.deps.txt").read_text(),
            }
        )
    first, second = runs

    sidecar = json.loads(first["sidecar"])
    assert sidecar["schema"] == 1
    # mcp is pruned before the sidecar is read, so the sidecar lists only what ships.
    assert [d["name"] for d in sidecar["distributions"]] == ["botocore", "pydantic-core"]

    # deps.txt and the sidecar name the same distributions at the same versions.
    deps = {(_normal(n), v) for n, v in (line.split("==") for line in first["deps"].split())}
    assert deps == {(_normal(d["name"]), d["version"]) for d in sidecar["distributions"]}

    # The sidecar sits beside the zip, not inside it, and the pruned package is not in the zip.
    with zipfile.ZipFile(io.BytesIO(first["zip"])) as zf:
        entries = zf.namelist()
    assert not any(n.endswith("dist-info.json") for n in entries)
    assert not any(n.startswith("mcp") for n in entries)

    # Two builds of the same input give byte-identical zips and sidecars.
    assert first["zip"] == second["zip"]
    assert first["sidecar"] == second["sidecar"]
