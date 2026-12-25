# SPDX-License-Identifier: Apache-2.0
"""The best-practice catalog: which customer-facing practice each scanner check backs.

Read by gen_practices.py (which renders it into the dashboard) and by check_agents.py Checks 2c
and 19 (which keep it in step with the runners' actual plans, in both directions).

Only the dashboard consumes the mapping. Agents emit check names and know nothing about
practices, which is why this file has no Python consumer inside agents/.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_PRACTICES = HERE / "practices.json"
DEFAULT_UNCATALOGUED = HERE / "uncatalogued.txt"

_REQUIRED = ("id", "label", "why", "pillar", "checks")
_EM_DASH = "—"
_UNCATALOGUED_KEY = re.compile(r"^\S+:\S+$")


@dataclass(frozen=True)
class PracticeCheck:
    agent: str
    check: str


@dataclass(frozen=True)
class Reference:
    framework: str
    id: str


@dataclass(frozen=True)
class Practice:
    id: str
    label: str
    why: str
    pillar: str
    checks: tuple[PracticeCheck, ...]
    references: tuple[Reference, ...] = ()


def _practice(raw: dict) -> Practice:
    for key in _REQUIRED:
        if key not in raw or (key != "checks" and not raw.get(key)):
            raise ValueError(f"practice {raw.get('id', '?')!r} is missing {key}")
    for key in ("label", "why"):
        if not isinstance(raw[key], str):
            raise ValueError(f"practice {raw['id']!r}: {key} must be a string")
        if _EM_DASH in raw[key]:
            raise ValueError(f"practice {raw['id']!r}: {key} contains an em dash")
    checks = raw["checks"]
    if not isinstance(checks, list) or not checks:
        raise ValueError(f"practice {raw['id']!r} needs at least one check")
    for c in checks:
        if not isinstance(c, dict) or not c.get("agent") or not c.get("check"):
            raise ValueError(f"practice {raw['id']!r} has a malformed check entry: {c!r}")
    refs = raw.get("references") or []
    for r in refs:
        if not isinstance(r, dict) or not r.get("framework") or not r.get("id"):
            raise ValueError(f"practice {raw['id']!r} has a malformed reference: {r!r}")
    return Practice(
        id=raw["id"],
        label=raw["label"],
        why=raw["why"],
        pillar=raw["pillar"],
        checks=tuple(PracticeCheck(agent=c["agent"], check=c["check"]) for c in checks),
        references=tuple(Reference(framework=r["framework"], id=r["id"]) for r in refs),
    )


def load_practices(path: Path | None = None) -> tuple[Practice, ...]:
    data = json.loads(Path(path or DEFAULT_PRACTICES).read_text())
    raw = data.get("practices")
    if not isinstance(raw, list):
        raise ValueError("practices.json must hold a 'practices' list")
    out = tuple(_practice(p) for p in raw)
    ids = [p.id for p in out]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise ValueError(f"duplicate practice ids: {dupes}")
    return out


def load_uncatalogued(path: Path | None = None) -> dict[str, str]:
    """Checks deliberately absent from the catalog, as {"<agent>:<check>": reason}.

    A reason is mandatory. The whole value of this file is that skipping a check is a decision
    somebody wrote down, not an omission nobody noticed.
    """
    out: dict[str, str] = {}
    for lineno, line in enumerate(Path(path or DEFAULT_UNCATALOGUED).read_text().splitlines(), 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        parts = text.split(None, 1)
        if len(parts) < 2:
            raise ValueError(
                f"uncatalogued.txt line {lineno}: {parts[0]!r} needs a reason (whitespace, then why)"
            )
        key, reason = parts[0], parts[1].strip()
        if not _UNCATALOGUED_KEY.match(key):
            raise ValueError(f"uncatalogued.txt line {lineno}: expected '<agent>:<check>', got {key!r}")
        if key in out:
            raise ValueError(f"uncatalogued.txt line {lineno}: duplicate entry {key}")
        out[key] = reason
    return out
