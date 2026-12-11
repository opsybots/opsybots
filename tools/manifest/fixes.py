# SPDX-License-Identifier: BUSL-1.1
"""Remediation guidance: how a customer fixes what a finding reports.

Keyed by the STEM of a finding_id (the literal prefix before any interpolated region or
resource discriminator), because one check emits several finding types with different fixes:
security-scanner's cloudtrail_posture alone produces sec-cloudtrail-no-multiregion,
sec-cloudtrail-posture and sec-cloudtrail-error.

Read by gen_fixes.py (which renders it into the dashboard) and by check_agents.py Check 2d
(which keeps the generated file in step with this catalog).

Agents know nothing about this file. It is applied at READ time in the dashboard, which is what
makes it reach findings already written to S3 and makes a wrong fix a one-line correction.

An entry exists only for a finding a customer can act on. A finding with nothing to fix (an
inventory listing, a coverage note) simply has no entry, and the dashboard renders no fix
section for it, the same read-fail-safe absence an unrecognised or retired finding type gets.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_FIXES = HERE / "fixes.json"

# aws: fixed in the customer's AWS account. opsybots: fixed in the dashboard, the connection or
# the reader role.
KINDS = ("aws", "opsybots")

# One expanded finding row should stay readable. A procedure longer than this is a runbook and
# belongs behind a reference, not inline under a finding.
MAX_STEPS = 8

_EM_DASH = "—"


@dataclass(frozen=True)
class Fix:
    id: str
    kind: str
    steps: tuple[str, ...]
    caveats: str | None = None


def _prose(fix_id: str, field: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"fix {fix_id!r}: {field} must be a non-empty string")
    if _EM_DASH in value:
        raise ValueError(f"fix {fix_id!r}: {field} contains an em dash")
    return value


def _fix(raw: dict) -> Fix:
    if not isinstance(raw, dict):
        raise ValueError(f"a fix entry must be an object, got {raw!r}")

    fix_id = raw.get("id")
    if not fix_id or not isinstance(fix_id, str):
        raise ValueError(f"a fix entry has no id: {raw!r}")

    kind = raw.get("kind")
    if kind not in KINDS:
        raise ValueError(f"fix {fix_id!r}: unknown kind {kind!r}, expected one of {KINDS}")

    steps = raw.get("steps")
    if not isinstance(steps, list) or not steps:
        raise ValueError(f"fix {fix_id!r}: steps must be a non-empty list")
    if len(steps) > MAX_STEPS:
        raise ValueError(f"fix {fix_id!r}: at most {MAX_STEPS} steps, got {len(steps)}")
    for i, step in enumerate(steps):
        _prose(fix_id, f"steps[{i}]", step)

    caveats = raw.get("caveats")
    if caveats is not None:
        caveats = _prose(fix_id, "caveats", caveats)

    return Fix(id=fix_id, kind=kind, steps=tuple(steps), caveats=caveats)


def load_fixes(path: Path | None = None) -> tuple[Fix, ...]:
    data = json.loads(Path(path or DEFAULT_FIXES).read_text())
    raw = data.get("fixes")
    if not isinstance(raw, list):
        raise ValueError("fixes.json must hold a 'fixes' list")
    out = tuple(_fix(f) for f in raw)
    ids = [f.id for f in out]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise ValueError(f"duplicate fix ids: {dupes}")
    return out
