# SPDX-License-Identifier: Apache-2.0
"""Release notes: docs/releases/vX.Y.Z.md (customer-edition release engineering spec 4.12).

    ---
    kind: security
    advisories:
      - OPSYBOTS-2027-001
    ---
    The body, Markdown, which becomes the record's notesMarkdown and the mirror's release notes.

`kind` is feature (an X.Y.0), security (a patch fixing at least one advisory) or maintenance (a patch
with deployability fixes only, no advisory). Advisory ids are CVE or GHSA ids where they exist,
otherwise ours (OPSYBOTS-YYYY-NNN). The notes ship public, so preflight leak-scans the file too.

    python3 tools/release/notes.py body docs/releases/v0.36.0.md     (prints the body)
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path

# Every deployed dashboard reads releases/index.json strictly (customer-edition I spec 4.3): a kind it
# does not know makes the WHOLE index unreadable to it. Adding, removing or respelling a kind is
# therefore an index format change and needs `schema: 2` (record.py, build_index). The dashboard's
# RELEASE_KINDS (lib/updates/release-index.ts) copies this tuple, and release-kinds.test.ts fails when
# the two disagree.
KINDS = ("feature", "security", "maintenance")
ADVISORY = re.compile(
    r"CVE-[0-9]{4}-[0-9]{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|OPSYBOTS-[0-9]{4}-[0-9]{3}"
)


class NotesError(Exception):
    pass


@dataclass(frozen=True)
class Notes:
    kind: str
    advisories: tuple[str, ...]
    body: str


def parse(text: str) -> Notes:
    if not text.startswith("---\n"):
        raise NotesError("no front matter: the file must start with ---")
    end = text.find("\n---\n", 4)
    if end < 0:
        raise NotesError("front matter is not closed with ---")
    front, body = text[4:end], text[end + len("\n---\n") :]
    kind, advisories, in_list, seen = None, [], False, set()
    for line in front.splitlines():
        if not line.strip():
            continue
        if in_list and line.startswith("  - "):
            advisories.append(line[4:].strip())
            continue
        in_list = False
        key, _, value = line.partition(":")
        value = value.strip()
        if key in seen:
            raise NotesError(f"front matter key {key!r} appears twice")
        seen.add(key)
        if key == "kind":
            kind = value
        elif key == "advisories":
            if value == "[]":
                continue
            if value.startswith("[") and value.endswith("]"):
                advisories.extend(v.strip() for v in value[1:-1].split(",") if v.strip())
            elif value == "":
                in_list = True
            else:
                raise NotesError(f"advisories must be a list, got {value!r}")
        else:
            raise NotesError(f"unknown front matter key {key!r}")
    if kind not in KINDS:
        raise NotesError(f"kind must be one of {', '.join(KINDS)}, got {kind!r}")
    bad = [a for a in advisories if not ADVISORY.fullmatch(a)]
    if bad:
        raise NotesError(f"not an advisory id (CVE, GHSA or OPSYBOTS-YYYY-NNN): {bad}")
    listed = set()
    for a in advisories:
        if a in listed:
            raise NotesError(f"advisory {a} is listed twice")
        listed.add(a)
    if not body.strip():
        raise NotesError("the notes have no body")
    return Notes(kind, tuple(advisories), body.lstrip("\n").rstrip() + "\n")


def kind_problem(notes: Notes, starts_line: bool) -> str | None:
    """Why the notes' kind cannot describe this release, or None (spec 4.2 R7c)."""
    if starts_line:
        return None if notes.kind == "feature" else f"an X.Y.0 is kind feature, not {notes.kind}"
    if notes.kind == "feature":
        return "a patch is kind security or maintenance, never feature (decision 17)"
    if notes.kind == "security" and not notes.advisories:
        return "a security patch names at least one advisory"
    if notes.kind == "maintenance" and notes.advisories:
        return "a maintenance patch names no advisory; one that fixes an advisory is kind security"
    return None


def path_for(repo: Path, version: str) -> Path:
    return Path(repo) / "docs" / "releases" / f"{version}.md"


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "body":
        print("usage: notes.py body <docs/releases/vX.Y.Z.md>", file=sys.stderr)
        return 2
    try:
        notes = parse(Path(argv[1]).read_text(encoding="utf-8"))
    except NotesError as e:
        print(f"{argv[1]}: {e}", file=sys.stderr)
        return 1
    sys.stdout.write(notes.body)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
