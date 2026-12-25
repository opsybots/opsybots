# SPDX-License-Identifier: Apache-2.0
"""The GitHub repository that releases this product, the one user who may release it, and the
operator's AWS CLI profile.

The repository and the releaser are CHECKS, not settings: the signing audit and the vouch refuse any
other repository before their first call, and preflight's R1c and the audit refuse any other actor. So
they come from a reviewed file in this repository, .github/release/identity.json, never from the
environment, which would make each check compare a value with itself (customer-edition G plan, Task 5).
The operator profile is the opposite, a SETTING the break-glass tools read: publish.sh runs every AWS
call under it. It lives in the same file because it names the vendor's account role, which no shipped
file may. The file is private because those names are: in the public tree the tools that need it
refuse with this module's message.

    python3 tools/release/repo_identity.py repository|releaser-id|operator-profile
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
IDENTITY_FILE = HERE.parents[1] / ".github" / "release" / "identity.json"
SLUG = re.compile(r"^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$")
PROFILE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class IdentityError(ValueError):
    pass


@dataclass(frozen=True)
class Identity:
    repository: str
    releaser_id: int
    operator_profile: str


def load(path: Path | None = None) -> Identity:
    path = IDENTITY_FILE if path is None else Path(path)
    try:
        doc = json.loads(path.read_text())
    except FileNotFoundError:
        raise IdentityError(f"{path} is missing: the release tools run only in the repository that releases this product") from None
    except json.JSONDecodeError as e:
        raise IdentityError(f"{path} is not valid JSON: {e}") from e
    if not isinstance(doc, dict) or doc.get("schema") != 1:
        raise IdentityError(f"{path}: expected an object with schema 1")
    repository, releaser, profile = doc.get("repository"), doc.get("releaserId"), doc.get("operatorProfile")
    if not isinstance(repository, str) or not SLUG.fullmatch(repository):
        raise IdentityError(f"{path}: repository must be owner/name, got {repository!r}")
    if isinstance(releaser, bool) or not isinstance(releaser, int) or releaser <= 0:
        raise IdentityError(f"{path}: releaserId must be a positive GitHub user id, got {releaser!r}")
    if not isinstance(profile, str) or not PROFILE.fullmatch(profile):
        raise IdentityError(f"{path}: operatorProfile must be an AWS CLI profile name, got {profile!r}")
    return Identity(repository, releaser, profile)


def main(argv: list[str]) -> int:
    fields = {"repository": "repository", "releaser-id": "releaser_id", "operator-profile": "operator_profile"}
    if len(argv) != 1 or argv[0] not in fields:
        print("usage: repo_identity.py repository|releaser-id|operator-profile", file=sys.stderr)
        return 2
    # No environment input here, test hook or otherwise: the CLI answers from the file beside it, and the
    # tests run a copy of this module inside a stub repository layout.
    try:
        ident = load()
    except IdentityError as e:
        print(f"repo_identity: {e}", file=sys.stderr)
        return 1
    print(getattr(ident, fields[argv[0]]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
