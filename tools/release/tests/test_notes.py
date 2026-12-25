# SPDX-License-Identifier: Apache-2.0
from pathlib import Path

import pytest

from notes import NotesError, kind_problem, main, parse, path_for

FEATURE = "---\nkind: feature\nadvisories: []\n---\nFirst release through release.yml.\n"
SECURITY = "---\nkind: security\nadvisories:\n  - CVE-2027-12345\n  - OPSYBOTS-2027-001\n---\nFixes two advisories.\n"


def test_front_matter_and_body():
    n = parse(SECURITY)
    assert n.kind == "security"
    assert n.advisories == ("CVE-2027-12345", "OPSYBOTS-2027-001")
    assert n.body == "Fixes two advisories.\n"
    assert parse(FEATURE).advisories == ()


def test_an_inline_list_reads_too():
    assert parse("---\nkind: security\nadvisories: [GHSA-x4jg-mjrx-434g]\n---\nb\n").advisories == ("GHSA-x4jg-mjrx-434g",)


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("kind: feature\n", "no front matter"),
        ("---\nkind: feature\n", "not closed"),
        ("---\nkind: bugfix\nadvisories: []\n---\nb\n", "kind must be one of"),
        ("---\nkind: security\nadvisories: [CVE-27-1]\n---\nb\n", "not an advisory id"),
        ("---\nkind: feature\nadvisories: []\nowner: x\n---\nb\n", "unknown front matter key"),
        ("---\nkind: feature\nadvisories: []\n---\n\n", "no body"),
    ],
)
def test_malformed_notes_are_refused(text, match):
    with pytest.raises(NotesError, match=match):
        parse(text)


@pytest.mark.parametrize(
    ("text", "starts_line", "problem"),
    [
        (FEATURE, True, None),
        (SECURITY, True, "an X.Y.0 is kind feature, not security"),
        (FEATURE, False, "a patch is kind security or maintenance, never feature (decision 17)"),
        (SECURITY, False, None),
        ("---\nkind: security\nadvisories: []\n---\nb\n", False, "a security patch names at least one advisory"),
        ("---\nkind: maintenance\nadvisories: []\n---\nb\n", False, None),
        ("---\nkind: maintenance\nadvisories: [CVE-2027-1234]\n---\nb\n", False, "a maintenance patch names no advisory; one that fixes an advisory is kind security"),
    ],
)
def test_the_kind_must_fit_the_release(text, starts_line, problem):
    assert kind_problem(parse(text), starts_line) == problem


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("---\nkind: feature\nkind: feature\nadvisories: []\n---\nb\n", "front matter key 'kind' appears twice"),
        ("---\nkind: security\nadvisories: [CVE-2027-1234]\nadvisories: [CVE-2027-1235]\n---\nb\n", "front matter key 'advisories' appears twice"),
        ("---\nkind: security\nadvisories: [CVE-2027-1234, CVE-2027-1234]\n---\nb\n", "advisory CVE-2027-1234 is listed twice"),
    ],
)
def test_repeated_keys_and_ids_are_refused(text, match):
    with pytest.raises(NotesError, match=match):
        parse(text)


@pytest.mark.parametrize(
    "advisory",
    [
        "GHSA-xxxx-xxxx-xxx",
        "GHSA-aaaa-bbbb-cccc",
        "OPSYBOTS-2027-01",
        "CVE-٢٠٢٧-1234",
    ],
)
def test_advisory_ids_are_exact_ascii_shapes(advisory):
    with pytest.raises(NotesError, match="not an advisory id"):
        parse(f"---\nkind: security\nadvisories: [{advisory}]\n---\nb\n")


def test_an_x_y_0_may_list_the_advisories_it_fixes():
    assert kind_problem(parse("---\nkind: feature\nadvisories: [CVE-2027-12345]\n---\nb\n"), True) is None


def test_the_body_keeps_its_first_line_indentation():
    assert parse("---\nkind: maintenance\nadvisories: []\n---\n    code block\n    more\n").body == "    code block\n    more\n"
    assert parse("---\nkind: maintenance\nadvisories: []\n---\n\n\nText\n").body == "Text\n"


def test_main_prints_the_body(tmp_path, capsys):
    path = tmp_path / "v0.0.1.md"
    path.write_text(SECURITY, encoding="utf-8")
    assert main(["body", str(path)]) == 0
    assert capsys.readouterr().out == "Fixes two advisories.\n"


def test_main_refuses_a_malformed_file_without_a_traceback(tmp_path, capsys):
    path = tmp_path / "v0.0.1.md"
    path.write_text("kind: feature\n", encoding="utf-8")
    assert main(["body", str(path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"{path}: no front matter: the file must start with ---\n"


def test_path_for_names_the_release_file():
    assert path_for(Path("/r"), "v0.36.0") == Path("/r/docs/releases/v0.36.0.md")
