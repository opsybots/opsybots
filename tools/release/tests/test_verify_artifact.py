# SPDX-License-Identifier: Apache-2.0
"""verify_artifact.py against synthetic zips, under both shapes a signature could take (spec 6.1).
The real shape is the one probe 1 recorded in signature-format.json; only the last test reads it, to check
the committed file is a recorded result and not a placeholder."""

import os
import re
import warnings
import zipfile

import pytest

from verify_artifact import load_format, verify
from zipwriter import write_zip

ENTRY_FORMAT = {"schema": 1, "signatureEntries": [r"SIGNATURE/.+"], "commentCarriesSignature": False, "modesPreserved": True}
COMMENT_FORMAT = {"schema": 1, "signatureEntries": [], "commentCarriesSignature": True, "modesPreserved": True}


@pytest.fixture
def unsigned(tmp_path):
    root = tmp_path / "src"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "handler.py").write_text("def handler(e, c): return 1\n")
    (root / "index.py").write_text("print('x')\n")
    path = tmp_path / "unsigned.zip"
    write_zip(root, path)
    return path


def signed_copy(unsigned, out, *, add=None, comment=b"", drop=None, change=None):
    with zipfile.ZipFile(unsigned) as src, zipfile.ZipFile(out, "w") as dst:
        for info in src.infolist():
            if info.filename == drop:
                continue
            data = src.read(info)
            if info.filename == change:
                data += b"# tampered\n"
            dst.writestr(info, data)
        for name, data in (add or {}).items():
            dst.writestr(name, data)
        dst.comment = comment
    return out


def entry_edited(unsigned, out, name, *, data=None, mode=None, add=None):
    """Copy `unsigned` into `out`, replacing `name`'s content and/or mode, then adding `add` entries."""
    with zipfile.ZipFile(unsigned) as src, zipfile.ZipFile(out, "w") as dst:
        for info in src.infolist():
            body = src.read(info)
            if info.filename == name:
                if data is not None:
                    body = data
                if mode is not None:
                    info.external_attr = mode << 16
            dst.writestr(info, body)
        for n, d in (add or {}).items():
            dst.writestr(n, d)
    return out


@pytest.fixture
def linked(tmp_path):
    """An unsigned build holding a file and a symlink to it, the shape of the dashboard's pnpm layout."""
    root = tmp_path / "linked-src"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "handler.py").write_text("def handler(e, c): return 1\n")
    os.symlink("pkg/handler.py", root / "link")
    path = tmp_path / "linked.unsigned.zip"
    write_zip(root, path)
    return path


def test_entries_plus_a_recorded_signature_entry_pass(unsigned, tmp_path):
    s = signed_copy(unsigned, tmp_path / "s.zip", add={"SIGNATURE/sig.p7": b"sig"})
    assert verify(s, unsigned, ENTRY_FORMAT) == []


def test_a_signature_in_the_comment_passes_when_that_is_the_recorded_format(unsigned, tmp_path):
    s = signed_copy(unsigned, tmp_path / "s.zip", comment=b"signature")
    assert verify(s, unsigned, COMMENT_FORMAT) == []
    assert verify(s, unsigned, ENTRY_FORMAT) != []


def test_an_added_entry_that_is_not_the_signature_fails(unsigned, tmp_path):
    s = signed_copy(unsigned, tmp_path / "s.zip", add={"SIGNATURE/sig.p7": b"sig", "evil.py": b"x"})
    assert any("evil.py" in p for p in verify(s, unsigned, ENTRY_FORMAT))


def test_a_changed_entry_fails(unsigned, tmp_path):
    s = signed_copy(unsigned, tmp_path / "s.zip", add={"SIGNATURE/sig.p7": b"sig"}, change="index.py")
    assert any("index.py: content differs" in p for p in verify(s, unsigned, ENTRY_FORMAT))


def test_a_missing_entry_fails(unsigned, tmp_path):
    s = signed_copy(unsigned, tmp_path / "s.zip", add={"SIGNATURE/sig.p7": b"sig"}, drop="index.py")
    assert any("index.py: missing" in p for p in verify(s, unsigned, ENTRY_FORMAT))


def test_a_missing_signature_fails(unsigned, tmp_path):
    s = signed_copy(unsigned, tmp_path / "s.zip")
    assert any("no signature" in p for p in verify(s, unsigned, ENTRY_FORMAT))
    assert any("no signature" in p for p in verify(s, unsigned, COMMENT_FORMAT))


def test_the_recorded_format_needs_every_signature_entry_not_just_the_directory(unsigned, tmp_path):
    """Probe 1 recorded META_INF/ and the .SF file; a zip that adds only the directory is not signed."""
    fmt = load_format()
    dir_only = signed_copy(unsigned, tmp_path / "d.zip", add={"META_INF/": b""})
    assert any("no signature" in p for p in verify(dir_only, unsigned, fmt))
    both = signed_copy(unsigned, tmp_path / "b.zip", add={"META_INF/": b"", "META_INF/aws_signer_signature_v1.0.SF": b"sig"})
    assert verify(both, unsigned, fmt) == []


def test_the_unsigned_build_itself_is_not_a_signed_zip(unsigned):
    assert verify(unsigned, unsigned, ENTRY_FORMAT) != []


def test_not_a_zip_fails(unsigned, tmp_path):
    bad = tmp_path / "bad.zip"
    bad.write_bytes(b"not a zip")
    assert verify(bad, unsigned, ENTRY_FORMAT) == ["not a zip: File is not a zip file"]


def test_the_committed_format_file_loads():
    fmt = load_format()
    assert fmt["schema"] == 1
    assert "signatureEntries" in fmt and "commentCarriesSignature" in fmt and "modesPreserved" in fmt


def test_the_committed_format_is_probe_1s_recorded_result_not_a_placeholder():
    """A placeholder, or a format that could never find a signature, would refuse every signed zip
    at release time; this refuses it at pull-request time instead."""
    fmt = load_format()
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", fmt["recordedOn"]), "recordedOn is not the day probe 1 ran"
    assert fmt["signatureEntries"] or fmt["commentCarriesSignature"], "the format names nowhere to find the signature"
    for pattern in fmt["signatureEntries"]:
        re.compile(pattern)


def test_a_changed_mode_fails(unsigned, tmp_path):
    s = entry_edited(unsigned, tmp_path / "s.zip", "index.py", mode=0o100755, add={"SIGNATURE/sig.p7": b"sig"})
    assert any(p.startswith("index.py: mode") for p in verify(s, unsigned, ENTRY_FORMAT))


def test_a_changed_link_target_fails(linked, tmp_path):
    s = entry_edited(linked, tmp_path / "s.zip", "link", data=b"pkg/other.py", add={"SIGNATURE/sig.p7": b"sig"})
    assert "link: content differs" in verify(s, linked, ENTRY_FORMAT)


def test_a_link_turned_into_a_regular_file_fails(linked, tmp_path):
    s = entry_edited(linked, tmp_path / "s.zip", "link", mode=0o100644, add={"SIGNATURE/sig.p7": b"sig"})
    assert any(p.startswith("link: mode") for p in verify(s, linked, ENTRY_FORMAT))


def test_a_duplicate_entry_fails(unsigned, tmp_path):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # zipfile warns "Duplicate name" when it writes the second entry
        s = signed_copy(unsigned, tmp_path / "s.zip", add={"index.py": b"print('x')\n", "SIGNATURE/sig.p7": b"sig"})
    assert verify(s, unsigned, ENTRY_FORMAT) == ["duplicate entry index.py"]


def test_a_changed_archive_comment_fails_under_the_entry_format(unsigned, tmp_path):
    s = signed_copy(unsigned, tmp_path / "s.zip", add={"SIGNATURE/sig.p7": b"sig"}, comment=b"changed")
    assert any("the archive comment changed" in p for p in verify(s, unsigned, ENTRY_FORMAT))


def test_an_unsigned_build_that_carries_a_comment_fails(unsigned, tmp_path):
    commented = signed_copy(unsigned, tmp_path / "commented.zip", comment=b"build")
    s = signed_copy(commented, tmp_path / "s.zip", add={"SIGNATURE/sig.p7": b"sig"}, comment=b"build")
    assert any("the unsigned build carries an archive comment" in p for p in verify(s, commented, ENTRY_FORMAT))


def test_a_missing_signed_path_is_a_problem_not_a_crash(unsigned, tmp_path):
    problems = verify(tmp_path / "missing.zip", unsigned, ENTRY_FORMAT)
    assert len(problems) == 1 and problems[0].startswith("not a zip:")
    # The signed zip opens, the unsigned one is missing: the verifier must still answer with a problem.
    s = signed_copy(unsigned, tmp_path / "s.zip", add={"SIGNATURE/sig.p7": b"sig"})
    problems = verify(s, tmp_path / "missing-unsigned.zip", ENTRY_FORMAT)
    assert len(problems) == 1 and problems[0].startswith("not a zip:")
