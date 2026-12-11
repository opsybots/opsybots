# SPDX-License-Identifier: BUSL-1.1
from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = REPO / "agents.manifest.json"

_REQUIRED = {"id", "package", "label", "pillar", "cfnParam", "usesBedrock", "onboardable"}


@dataclass(frozen=True)
class Agent:
    id: str
    package: str
    label: str
    pillar: str
    cfn_param: str
    uses_bedrock: bool
    onboardable: bool
    # The scan depths this agent runs at, when it has more than one (#310). Only
    # security-scanner does: ("tier1", "full"). Empty for every other agent, meaning one tier.
    #
    # Declared rather than derived because it CANNOT be derived. The values live in three
    # places that no single read can reconcile: the runner's PlannedScan tiers, the per-agent
    # Terraform rules, and the CFN template's schedules. The rule NAMES are not a usable
    # source either -- "<prefix>-security-scanner-tier1-us-east-1" and
    # "<prefix>-cost-watchdog-us-east-1" have the same shape, so nothing distinguishes a tier
    # suffix from a region one. check-agents Check 13 is what ties the declaration to the
    # schedules in BOTH deploy tracks and to the runner's own tier registry.
    scan_modes: tuple[str, ...] = ()


@dataclass(frozen=True)
class Manifest:
    artifact_version: str
    home_regions: tuple[str, ...]
    agents: tuple[Agent, ...]
    # The templates the release renders the signing mapping into (customer-edition E spec 4.5).
    signed_templates: tuple[str, ...] = ()


def _scan_modes(a: dict) -> tuple[str, ...]:
    raw = a.get("scanModes")
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(m, str) and m for m in raw):
        raise ValueError(f"agent {a.get('id', '?')} scanModes must be a list of non-empty strings")
    if len(set(raw)) != len(raw):
        raise ValueError(f"agent {a.get('id', '?')} scanModes has duplicates: {raw}")
    # One declared mode is rejected rather than tolerated. The dashboard splits an agent's row
    # per mode, so a single-entry list produces a "split" of one, which is strictly worse than
    # not declaring the field: it adds a tier label and a second Run Now button that offer no
    # choice. Omit the field instead, which is what every other agent does.
    if len(raw) == 1:
        raise ValueError(
            f"agent {a.get('id', '?')} declares one scanMode ({raw[0]!r}); omit scanModes instead"
        )
    return tuple(raw)


def load_manifest(path: Path | None = None) -> Manifest:
    path = Path(path) if path else DEFAULT_MANIFEST
    data = json.loads(path.read_text())
    if "artifactVersion" not in data or "agents" not in data:
        raise ValueError("manifest missing artifactVersion or agents")
    home = tuple(data.get("homeRegions") or ())
    if not home:
        raise ValueError("manifest missing homeRegions")
    agents: list[Agent] = []
    seen_ids: set[str] = set()
    seen_pkgs: set[str] = set()
    seen_params: set[str] = set()
    for a in data["agents"]:
        missing = _REQUIRED - a.keys()
        if missing:
            raise ValueError(f"agent {a.get('id', '?')} missing fields: {sorted(missing)}")
        if a["id"] in seen_ids:
            raise ValueError(f"duplicate agent id: {a['id']}")
        if a["package"] in seen_pkgs:
            raise ValueError(f"duplicate package: {a['package']}")
        if a["cfnParam"] in seen_params:
            raise ValueError(f"duplicate cfnParam: {a['cfnParam']}")
        seen_ids.add(a["id"])
        seen_pkgs.add(a["package"])
        seen_params.add(a["cfnParam"])
        agents.append(Agent(
            id=a["id"], package=a["package"], label=a["label"], pillar=a["pillar"],
            cfn_param=a["cfnParam"], uses_bedrock=bool(a["usesBedrock"]),
            onboardable=bool(a["onboardable"]),
            scan_modes=_scan_modes(a),
        ))
    signed = data.get("signedTemplates", [])
    # One file directly under cloudformation/: no "..", no subdirectory, no bare ".yaml".
    if not isinstance(signed, list) or not all(
        isinstance(p, str) and re.fullmatch(r"cloudformation/[A-Za-z0-9][A-Za-z0-9._-]*\.yaml", p) for p in signed
    ):
        raise ValueError("signedTemplates must be a list of cloudformation/<name>.yaml paths")
    if len(set(signed)) != len(signed):
        raise ValueError(f"signedTemplates has duplicates: {signed}")
    return Manifest(
        artifact_version=data["artifactVersion"], home_regions=home, agents=tuple(agents),
        signed_templates=tuple(signed),
    )


def agent_ids(m: Manifest) -> list[str]:
    return [a.id for a in m.agents]


def id_to_package(m: Manifest) -> dict[str, str]:
    return {a.id: a.package for a in m.agents}


def _main(argv: list[str]) -> int:
    m = load_manifest()
    cmd = argv[0] if argv else "ids"
    if cmd == "ids":
        print(" ".join(agent_ids(m)))
    elif cmd == "regions":
        print(" ".join(m.home_regions))
    elif cmd == "version":
        print(m.artifact_version)
    else:
        print(f"unknown command: {cmd} (use ids|regions|version)", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
