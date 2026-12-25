# SPDX-License-Identifier: Apache-2.0
"""The agents template's own function zips, built the way build-inside.sh builds them and loaded the
way the Lambda runtime loads them (customer-edition install package spec 4.5). The other tests cover
the file list and the handlers' logic from their source; this one proves the zip itself is right: the
handler is at the root where `Handler: index.handler` looks for it, with the license beside it, and it
imports from the zip."""

import importlib.util
import sys
import types
import zipfile
import zipimport
from pathlib import Path

import pytest

import layout
import zipwriter

REPO = Path(__file__).resolve().parents[3]
FUNCTIONS = REPO / "cloudformation" / "functions"


def build_zip(directory: Path, out: Path) -> None:
    """`zipwriter.py <dir> <out>.zip --extra=LICENSE=LICENSE`, the line in build-inside.sh's agents arm
    (it runs at the checkout root, so the license path is relative there; here it is spelled out)."""
    assert zipwriter.main([str(directory), str(out), f"--extra=LICENSE={REPO / 'LICENSE'}"]) == 0


def test_both_function_directories_are_covered():
    # An empty list would let the parametrized tests below pass without running anything.
    assert layout.function_names(REPO) == ["empty-bucket", "first-run"]


@pytest.mark.parametrize("name", layout.function_names(REPO))
def test_the_built_zip_holds_the_license_and_the_handler_at_its_root(tmp_path, name):
    out = tmp_path / f"{name}.zip"
    build_zip(FUNCTIONS / name, out)
    with zipfile.ZipFile(out) as zf:
        assert zf.namelist() == ["LICENSE", "index.py"]
        assert zf.read("LICENSE") == (REPO / "LICENSE").read_bytes()
        assert zf.read("index.py") == (FUNCTIONS / name / "index.py").read_bytes()


@pytest.mark.parametrize("name", layout.function_names(REPO))
def test_the_handler_imports_from_the_zip_and_is_callable(tmp_path, monkeypatch, name):
    """Imported from the zip itself, with a fake boto3 (the runtime provides the real one) and no
    bytecode written. The handler is never called: it would answer CloudFormation's URL."""
    out = tmp_path / f"{name}.zip"
    build_zip(FUNCTIONS / name, out)
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    monkeypatch.setitem(sys.modules, "boto3", types.SimpleNamespace())
    # The module name must be "index": the template's Handler is index.handler, and a zip importer
    # finds a module by its last name component.
    spec = zipimport.zipimporter(str(out)).find_spec("index")
    assert spec is not None, f"{name}.zip has no importable index module"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert callable(module.handler)
    assert Path(module.__file__).parent == out  # it really came out of the zip
