# SPDX-License-Identifier: BUSL-1.1
"""Pack the dashboard's OpenNext build (customer-edition release engineering spec 4.4, 4.8).

    pack_web.py customer --open-next <.open-next> --out <dir> [--notices <THIRD-PARTY-NOTICES>]

`customer` writes web.zip (the server function plus opsybots-assets.json at its root) and
web-assets.zip (the static assets), after the asset rules and a check that OpenNext's debug mode is
off in the built bundle. `pack_server` is the zip, the symlink count and the load check that web.zip
goes through. Both zips carry the dashboard's own LICENSE at their root (license.DASHBOARD_LICENSE_PATH),
not the repository's BSL one: the dashboard is proprietary, and license_check.py compares them with it.
Both also carry the --notices file as THIRD-PARTY-NOTICES (notices.py), which the release always
passes. Without it the zips carry none, which only the pull-request pack check does, since it has no
notices for its build: license_check.py refuses a release's dashboard zip without the file.

THE LOAD CHECK. The zip is unpacked into a scratch directory, links recreated as links, and
index.mjs is imported FROM THERE with the Lambda runtime's `awslambda` global stubbed, so a zip that
cannot resolve its own dependencies fails here instead of at the function's first cold start.

Errors print `::error::<label>: <message>` (GitHub's annotation form) and exit 1.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from assets import check_assets, manifest_json  # noqa: E402
import license as license_terms  # noqa: E402
from notices import NOTICES  # noqa: E402
import source_maps  # noqa: E402
from zipwriter import extract_zip, is_link, write_zip  # noqa: E402

LOAD_SCRIPT = """
globalThis.awslambda = { streamifyResponse: (f) => f, HttpResponseStream: { from: (s) => s } };
const m = await import(process.cwd() + "/index.mjs");
if (typeof m.handler !== "function") {
  console.error("index.mjs exports no handler function");
  process.exit(1);
}
console.log("handler function");
process.exit(0);
"""
ERROR_LINE = re.compile(r"^[A-Za-z]*Error( \[[A-Z_]+\])?: ")
DEBUG_OFF = "globalThis.openNextDebug = false;"
DEBUG_ON = "globalThis.openNextDebug = true;"


class PackError(Exception):
    pass


def absolute_links(root: Path) -> list[tuple[Path, str]]:
    found = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            path = Path(dirpath) / name
            if path.is_symlink() and os.readlink(path).startswith("/"):
                found.append((path, os.readlink(path)))
    return sorted(found)


def env_files(root: Path) -> list[str]:
    """Every entry under `root` named like an environment file (`.env`, `.env.production`, ...), as a
    path relative to it. Next copies .env and .env.production into .next/standalone and OpenNext's
    copyEnvFile copies them into the server function, so one in the checkout would ship the builder's
    values to every customer. Directories are not looked inside through a link; a link named like one
    counts."""
    found = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        linked_dirs = [d for d in dirnames if (Path(dirpath) / d).is_symlink()]
        for name in filenames + linked_dirs:
            if name.startswith(".env"):
                found.append((Path(dirpath) / name).relative_to(root).as_posix())
    return sorted(found)


def count_tree_links(root: Path) -> int:
    n = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        n += sum(1 for name in dirnames + filenames if (Path(dirpath) / name).is_symlink())
    return n


def load_check(zip_path: Path) -> str:
    """Import index.mjs from an unpacked copy of the zip; return what it printed."""
    with tempfile.TemporaryDirectory() as tmp:
        extract_zip(zip_path, Path(tmp))
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", LOAD_SCRIPT],
            cwd=tmp,
            capture_output=True,
            text=True,
        )
    output = (proc.stdout + proc.stderr).strip()
    if proc.returncode != 0:
        lines = output.splitlines()
        reason = next((l for l in lines if ERROR_LINE.match(l)), None)
        reason = reason or next((l for l in lines if l.strip()), "no output")
        print(output)
        raise PackError(f"{zip_path.name} does not load: {reason}")
    # The verdict is stdout's last line alone: a bundle may write to stderr while it is imported.
    stdout_lines = proc.stdout.strip().splitlines()
    last = stdout_lines[-1] if stdout_lines else ""
    if last != "handler function":
        print(output)
        raise PackError(
            f"{zip_path.name} does not load: index.mjs did not report a handler function (stdout: {last!r})"
        )
    return last


def pack_server(bundle: Path, out: Path, extra: dict[str, bytes] | None = None) -> tuple[int, str]:
    """Zip `bundle` into `out` with links kept, prove the link count and the load. Returns
    (links, what the load check printed)."""
    if not (bundle / "index.mjs").is_file():
        raise PackError(f"no {bundle}/index.mjs, the file the web function's handler (index.handler) loads")
    leaked = env_files(bundle)
    if leaked:
        raise PackError(
            f"{leaked[0]} is an environment file (environment files in the bundle: {len(leaked)}). "
            "A release must not ship the builder's environment: remove it and build from a clean checkout."
        )
    bad = absolute_links(bundle)
    if bad:
        link, target = bad[0]
        raise PackError(
            f"{link} is an absolute symlink (to {target}), which points at nothing on Lambda "
            f"(absolute links in the bundle: {len(bad)}). The bundle's links must be relative."
        )
    try:
        write_zip(bundle, out, extra=extra)
    except ValueError as e:
        raise PackError(f"{out.name} cannot be written: {e}") from e
    tree_links = count_tree_links(bundle)
    with zipfile.ZipFile(out) as zf:
        zip_links = sum(1 for i in zf.infolist() if is_link(i))
    if zip_links != tree_links:
        raise PackError(f"{out.name} holds {zip_links} symlinks, the bundle has {tree_links}")
    return zip_links, load_check(out)


def check_debug_off(bundle: Path) -> None:
    """OpenNext's debug mode logs whole events, cookies included, and is fixed at build (C spec
    section 5). Its build banner says which way it was built."""
    if not (bundle / "index.mjs").is_file():
        raise PackError(f"no {bundle}/index.mjs, the file the web function's handler (index.handler) loads")
    index = (bundle / "index.mjs").read_text(errors="replace")
    if DEBUG_ON in index:
        raise PackError("the server bundle was built with OpenNext's debug mode on (OPEN_NEXT_DEBUG set)")
    if DEBUG_OFF not in index:
        raise PackError(
            "the server bundle has no OpenNext build banner (globalThis.openNextDebug = false;), "
            "so whether debug mode is off cannot be shown"
        )
    if "sourceMappingURL=data:" in index:
        raise PackError("the server bundle carries an inline source map, which only OpenNext's debug mode emits")


def pack_customer(open_next: Path, out_dir: Path, notices: bytes | None) -> dict:
    """Pack web.zip and web-assets.zip into `out_dir`, each carrying `notices` as THIRD-PARTY-NOTICES at
    its root, or none when it is None (the module docstring says who passes None)."""
    bundle = open_next / "server-functions" / "default"
    assets = open_next / "assets"
    check_debug_off(bundle)
    problems = check_assets(assets)
    if problems:
        raise PackError("; ".join(problems))
    try:
        licence = license_terms.DASHBOARD_LICENSE_PATH.read_bytes()
    except OSError as e:
        raise PackError(f"the dashboard's LICENSE cannot be read: {e}") from e
    third_party = {NOTICES: notices} if notices is not None else {}
    out_dir.mkdir(parents=True, exist_ok=True)
    links, loaded = pack_server(
        bundle, out_dir / "web.zip", extra={"opsybots-assets.json": manifest_json(assets), "LICENSE": licence, **third_party}
    )
    try:
        stats = write_zip(assets, out_dir / "web-assets.zip", extra={"LICENSE": licence, **third_party})
    except ValueError as e:
        raise PackError(f"web-assets.zip cannot be written: {e}") from e
    found: list[str] = []
    for name in ("web.zip", "web-assets.zip"):
        with zipfile.ZipFile(out_dir / name) as zf:
            found += source_maps.problems(zf, name)
    if found:
        raise PackError("; ".join(found))
    return {"links": links, "loads": loaded, "assets": stats["files"]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Pack the dashboard's OpenNext build.")
    ap.add_argument("--label", default="web artifact pack")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("customer")
    c.add_argument("--open-next", required=True, type=Path)
    c.add_argument("--out", required=True, type=Path)
    c.add_argument("--notices", type=Path, help="THIRD-PARTY-NOTICES for both zips (notices.py write)")
    args = ap.parse_args(argv)
    try:
        try:
            notices = args.notices.read_bytes() if args.notices is not None else None
        except OSError as e:
            raise PackError(f"the third-party notices cannot be read: {e}") from e
        got = pack_customer(args.open_next, args.out, notices)
        print(f"web.zip: {got['links']} symlinks, loads: {got['loads']}; web-assets.zip: {got['assets']} files")
    except PackError as e:
        print(f"::error::{args.label}: {e}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
