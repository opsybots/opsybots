# SPDX-License-Identifier: Apache-2.0
import json
import sys
from pathlib import Path

import pytest

# Make `import versions`, `import record` and the rest work when pytest runs from the repo root:
# tools/release is a directory of scripts, not a package.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


@pytest.fixture(autouse=True)
def release_identity(tmp_path_factory, monkeypatch):
    """Every test sees the example identity, never the real one: the release tools read the
    repository, the releaser and the operator's AWS profile from .github/release/identity.json
    (repo_identity.py)."""
    import repo_identity

    path = tmp_path_factory.mktemp("identity") / "identity.json"
    path.write_text(
        json.dumps({"schema": 1, "repository": "example-owner/example-repo", "releaserId": 1034048, "operatorProfile": "example-profile"})
    )
    monkeypatch.setattr(repo_identity, "IDENTITY_FILE", path)
    return path


@pytest.fixture(autouse=True)
def example_signing_profiles(monkeypatch):
    """The audit reads the pinned profiles from a module global, not a flag (audit_signing.PROFILES_FILE),
    so a test that does not name its own file sees the example one, never the committed one."""
    import audit_signing

    monkeypatch.setattr(audit_signing, "PROFILES_FILE", Path(__file__).resolve().parent / "fixtures" / "signing-profiles.json")
