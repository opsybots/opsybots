# SPDX-License-Identifier: Apache-2.0
import re
import zipfile

import build_artifacts as ba
import prune_unused


def _normalized(name):
    """PEP 503, the spelling UNUSED_DISTRIBUTIONS uses: `python_multipart` -> `python-multipart`."""
    return re.sub(r"[-_.]+", "-", name).lower()


def test_build_one_cost_watchdog_is_valid_and_deterministic():
    z1 = ba.build_one("cost-watchdog", "cost_watchdog")
    sha1 = (ba.DIST / "cost-watchdog.zip.sha256").read_text()

    with zipfile.ZipFile(z1) as zf:
        names = zf.namelist()
        # handler module + shared lib + a third-party dep all present at root
        assert "cost_watchdog/lambda_handler.py" in names
        assert "opsybots_agents/__init__.py" in names
        assert any(n.startswith("strands/") for n in names)
        unzipped = sum(i.file_size for i in zf.infolist())

    # comfortably under Lambda's 250 MB unzipped ceiling (spike measured ~65 MB)
    assert unzipped < 250 * 1024 * 1024
    assert unzipped > 30 * 1024 * 1024  # sanity: deps really are bundled

    # deterministic: rebuild -> identical sha
    ba.build_one("cost-watchdog", "cost_watchdog")
    sha2 = (ba.DIST / "cost-watchdog.zip.sha256").read_text()
    assert sha1 == sha2


def test_built_zip_carries_no_pruned_dependency():
    """`mcp` must not reach a customer bundle (#463).

    strands-agents requires it and we never import it, so it ships as dead weight that raises
    four HIGH Inspector findings per agent inside the customer's own account.
    """
    z = ba.build_one("cost-watchdog", "cost_watchdog")
    with zipfile.ZipFile(z) as zf:
        names = zf.namelist()

    assert not [n for n in names if n == "mcp" or n.startswith(("mcp/", "mcp-"))]
    # The rest of the set, by .dist-info and by the import names that differ from it, the
    # compiled cffi backend and the console scripts included.
    tops = {n.split("/", 1)[0] for n in names}
    infos = {_normalized(t.split("-", 1)[0]) for t in tops if t.endswith(".dist-info")}
    assert not infos & set(prune_unused.UNUSED_DISTRIBUTIONS)
    assert not tops & {"jwt", "cryptography", "cffi", "dotenv", "multipart", "python_multipart"}
    assert not [t for t in tops if t.startswith("_cffi_backend")]
    assert not {"bin/mcp", "bin/uvicorn", "bin/dotenv", "bin/cffi-gen-src"} & set(names)
    # The dependency that PULLS mcp has to survive, or the prune took the agent with it.
    assert any(n.startswith("strands/") for n in names)


def test_deps_sidecar_does_not_advertise_a_pruned_dependency():
    """The published sidecar must describe what actually ships, not what pip resolved."""
    ba.build_one("cost-watchdog", "cost_watchdog")
    deps = (ba.DIST / "cost-watchdog.zip.deps.txt").read_text().splitlines()

    assert not [d for d in deps if d.startswith("mcp==")]
    shipped = {_normalized(d.split("==", 1)[0]) for d in deps}
    assert not shipped & set(prune_unused.UNUSED_DISTRIBUTIONS)
    # Underscored: the sidecar is derived from .dist-info directory names, which escape the
    # distribution name, so this reads strands_agents rather than strands-agents.
    assert any(d.startswith("strands_agents==") for d in deps)
