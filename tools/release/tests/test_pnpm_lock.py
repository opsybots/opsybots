# SPDX-License-Identifier: Apache-2.0
import re
from pathlib import Path

import pytest

import pnpm_lock

REPO = Path(__file__).resolve().parents[3]
SAMPLE = """lockfileVersion: '9.0'

settings:
  autoInstallPeers: true

importers:

  .:
    dependencies:
      next:
        specifier: 16.3.4
        version: 16.3.4(react@19.2.0)

packages:

  '@aws-crypto/util@5.2.0':
    resolution: {integrity: sha512-AAAA==}

  next@16.3.4:
    resolution: {integrity: sha512-BBBB==}
    engines: {node: '>=20'}

  react@19.2.0:
    resolution: {integrity: sha512-CCCC==}

snapshots:

  '@aws-crypto/util@5.2.0':
    dependencies:
      tslib: 2.8.1

  next@16.3.4(react@19.2.0):
    dependencies:
      react: 19.2.0
      '@aws-crypto/util': 5.2.0
    optionalDependencies:
      sharp: 0.35.4

  react@19.2.0: {}
"""


def test_reads_integrity_by_name_and_version():
    lock = pnpm_lock.parse(SAMPLE)
    assert lock.integrity == {
        "@aws-crypto/util@5.2.0": "sha512-AAAA==",
        "next@16.3.4": "sha512-BBBB==",
        "react@19.2.0": "sha512-CCCC==",
    }


def test_reads_dependency_edges_without_peer_suffixes():
    lock = pnpm_lock.parse(SAMPLE)
    assert lock.dependencies_of("next", "16.3.4") == ["@aws-crypto/util@5.2.0", "react@19.2.0", "sharp@0.35.4"]
    assert lock.dependencies_of("react", "19.2.0") == []


@pytest.mark.parametrize(
    ("key", "want"),
    [("@scope/name@1.2.3", ("@scope/name", "1.2.3")), ("name@1.2.3(peer@1.0.0)", ("name", "1.2.3"))],
)
def test_split_key(key, want):
    assert pnpm_lock.split_key(key) == want


def test_refuses_another_lockfile_version():
    with pytest.raises(ValueError):
        pnpm_lock.parse("lockfileVersion: '6.0'\n")


SNAPSHOT_HEADER = re.compile(r"  (?P<q>'?)(?P<key>[^' ].*?)(?P=q):(?: \{\})?")
EDGE_LINE = re.compile(r"      (?P<q>'?)(?P<dep>[^' ].*?)(?P=q): (?P<vq>'?)(?P<ver>[^'(]+)(?:\(.*\))?(?P=vq)")


def raw_edge_pairs(text: str) -> set[tuple[str, str]]:
    """The distinct (snapshot key without its peer suffix, dep@version) pairs on the raw dependencies
    and optionalDependencies lines of the snapshots section, read here without pnpm_lock: peer variants
    of one name@version merge, as the parser merges them."""
    block = text.split("\nsnapshots:\n", 1)[1]
    pairs, base, in_edges = set(), None, False
    for line in block.splitlines():
        header = SNAPSHOT_HEADER.fullmatch(line)
        if header:
            base, in_edges = header["key"].split("(", 1)[0], False
        elif line.startswith("    ") and not line.startswith("     "):
            in_edges = line.strip() in ("dependencies:", "optionalDependencies:")
        elif in_edges and line.strip():
            edge = EDGE_LINE.fullmatch(line)
            assert edge, f"an edge line this count cannot read: {line!r}"
            # A registry alias (`string-width-cjs: string-width@4.2.3`) names its target in the value.
            alias = "@" in edge["ver"][1:]
            pairs.add((base, edge["ver"] if alias else f"{edge['dep']}@{edge['ver']}"))
    return pairs


def assert_lock_complete(path):
    # Count the packages: headers from the raw text, independently of the parser, so a dropped entry shows.
    text = Path(path).read_text()
    block = text.split("\npackages:\n", 1)[1].split("\nsnapshots:\n", 1)[0]
    headers = [line for line in block.splitlines() if re.fullmatch(r"  \S.*:", line)]
    lock = pnpm_lock.load(path)
    assert len(headers) > 0
    assert len(lock.integrity) == len(headers)
    assert set(lock.deps) == set(lock.integrity)
    # Every edge, counted from the raw lines independently of the parser: a lost edge (or a lost
    # optionalDependencies block) shows.
    pairs = raw_edge_pairs(text)
    assert len(pairs) == sum(len(v) for v in lock.deps.values())
    assert pairs == {(key, dep) for key, deps in lock.deps.items() for dep in deps}
    assert all(v.startswith("sha512-") for v in lock.integrity.values())
    assert any(k.startswith("next@16.") for k in lock.integrity)
    # Every dependency edge names a package the packages section knows.
    unknown = {d for deps in lock.deps.values() for d in deps if d not in lock.integrity}
    assert unknown == set()


NO_PACKAGES = """lockfileVersion: '9.0'

snapshots:

  react@19.2.0: {}
"""

NO_SNAPSHOTS = """lockfileVersion: '9.0'

packages:

  react@19.2.0:
    resolution: {integrity: sha512-CCCC==}
"""


def test_the_real_dashboard_lockfile_parses_completely():
    assert_lock_complete(REPO / "tools" / "dashboard" / "pnpm-lock.yaml")


def test_refuses_a_lockfile_without_a_packages_section():
    with pytest.raises(ValueError, match=re.escape("lockfile has no packages: section")):
        pnpm_lock.parse(NO_PACKAGES)


def test_refuses_a_lockfile_without_a_snapshots_section():
    with pytest.raises(ValueError, match=re.escape("lockfile has no snapshots: section")):
        pnpm_lock.parse(NO_SNAPSHOTS)


def test_refuses_a_package_whose_resolution_carries_no_integrity():
    text = """lockfileVersion: '9.0'

packages:

  mylib@1.0.0:
    resolution: {tarball: https://example.com/mylib-1.0.0.tgz}

snapshots:

  mylib@1.0.0: {}
"""
    message = "mylib@1.0.0: its resolution carries no integrity (git, tarball or directory dependency?), which the SBOM needs"
    with pytest.raises(ValueError, match=re.escape(message)):
        pnpm_lock.parse(text)


def test_refuses_a_package_entry_with_no_resolution_line_before_another_entry():
    text = """lockfileVersion: '9.0'

packages:

  mylib@1.0.0:
    engines: {node: '>=20'}

  react@19.2.0:
    resolution: {integrity: sha512-CCCC==}

snapshots:

  react@19.2.0: {}
"""
    with pytest.raises(ValueError, match=re.escape("mylib@1.0.0: packages entry has no resolution line")):
        pnpm_lock.parse(text)


def test_refuses_a_last_package_entry_with_no_resolution_line():
    text = """lockfileVersion: '9.0'

packages:

  react@19.2.0:
    resolution: {integrity: sha512-CCCC==}

  mylib@1.0.0:
    engines: {node: '>=20'}

snapshots:

  react@19.2.0: {}
"""
    with pytest.raises(ValueError, match=re.escape("mylib@1.0.0: packages entry has no resolution line")):
        pnpm_lock.parse(text)


def test_refuses_a_resolution_line_before_any_package_entry():
    text = """lockfileVersion: '9.0'

packages:

    resolution: {integrity: sha512-CCCC==}

snapshots:

  react@19.2.0: {}
"""
    with pytest.raises(ValueError, match=re.escape("packages: a resolution line appears before any entry")):
        pnpm_lock.parse(text)


@pytest.mark.parametrize(
    ("value", "shown"),
    [
        ("link:../x", "link:../x"),
        ("string-width@link:../x", "string-width@link:../x"),
        ("'@scope/x@file:../x'", "@scope/x@file:../x"),
        ("https://example.com/x.tgz", "https://example.com/x.tgz"),
    ],
)
def test_refuses_a_dependency_that_is_an_alias_or_not_from_the_registry(value, shown):
    text = """lockfileVersion: '9.0'

packages:

  foo@1.0.0:
    resolution: {integrity: sha512-AAAA==}

snapshots:

  foo@1.0.0:
    dependencies:
      bar: VALUE
""".replace("VALUE", value)
    message = f"foo@1.0.0: dependency bar is {shown}, an alias or a non-registry dependency this reader does not understand"
    with pytest.raises(ValueError, match=re.escape(message)):
        pnpm_lock.parse(text)


ALIASES = """lockfileVersion: '9.0'

packages:

  '@isaacs/cliui@8.0.2':
    resolution: {integrity: sha512-AAAA==}

  string-width@4.2.3:
    resolution: {integrity: sha512-BBBB==}

  string-width@5.1.2:
    resolution: {integrity: sha512-CCCC==}

  '@scope/ui@1.0.0':
    resolution: {integrity: sha512-DDDD==}

  react@19.2.0:
    resolution: {integrity: sha512-EEEE==}

snapshots:

  '@isaacs/cliui@8.0.2':
    dependencies:
      string-width: 5.1.2
      string-width-cjs: string-width@4.2.3
      ui-compat: '@scope/ui@1.0.0(react@19.2.0)'

  string-width@4.2.3: {}

  string-width@5.1.2: {}

  '@scope/ui@1.0.0(react@19.2.0)':
    dependencies:
      react: 19.2.0

  react@19.2.0: {}
"""


def test_reads_a_registry_alias_as_an_edge_to_the_package_it_names():
    lock = pnpm_lock.parse(ALIASES)
    assert lock.dependencies_of("@isaacs/cliui", "8.0.2") == [
        "@scope/ui@1.0.0",
        "string-width@4.2.3",
        "string-width@5.1.2",
    ]


def test_refuses_an_alias_of_a_package_the_lock_does_not_hold():
    text = ALIASES.replace("string-width-cjs: string-width@4.2.3", "string-width-cjs: string-width@4.2.4")
    message = "@isaacs/cliui@8.0.2: dependency string-width-cjs is an alias of string-width@4.2.4, which is not a packages entry"
    with pytest.raises(ValueError, match=re.escape(message)):
        pnpm_lock.parse(text)


def test_the_independent_edge_count_reads_an_alias_as_the_parser_does():
    lock = pnpm_lock.parse(ALIASES)
    assert raw_edge_pairs(ALIASES) == {(key, dep) for key, deps in lock.deps.items() for dep in deps}


def test_ignores_transitive_peer_dependencies_and_optional_by_name():
    text = """lockfileVersion: '9.0'

packages:

  next@16.3.4:
    resolution: {integrity: sha512-BBBB==}

  react@19.2.0:
    resolution: {integrity: sha512-CCCC==}

  fsevents@2.3.3:
    resolution: {integrity: sha512-DDDD==}
    os: [darwin]

snapshots:

  next@16.3.4:
    dependencies:
      react: 19.2.0
    transitivePeerDependencies:
      - react-dom
      - sass

  react@19.2.0: {}

  fsevents@2.3.3:
    optional: true
"""
    lock = pnpm_lock.parse(text)
    assert lock.dependencies_of("next", "16.3.4") == ["react@19.2.0"]
    assert lock.dependencies_of("fsevents", "2.3.3") == []
