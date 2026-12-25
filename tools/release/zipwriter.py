# SPDX-License-Identifier: Apache-2.0
"""A deterministic zip writer and a reader that keeps symlinks (customer-edition release engineering
spec 4.8).

Two builds of one commit must give the same bytes, so every entry gets the same fixed timestamp,
entries are written in sorted order whatever order the filesystem lists them in, and modes are
normalized: 0644, or 0755 where the source file is executable. Symbolic links are stored AS LINKS
(mode 0120777, the link target as the entry's content), never followed: the dashboard's pnpm
node_modules layout is links, and a zip that follows them cannot load (found
2026-09-23). Directories are not stored; they are implied by their entries.

It replaces `zip -r -X -y`, which keeps each file's mtime. Standard library only, so the Node build
image needs no zip tools.

    python3 tools/release/zipwriter.py <directory> <out.zip> [--extra=NAME=PATH ...]
"""

from __future__ import annotations

import os
import posixpath
import stat
import sys
import zipfile
from pathlib import Path, PurePosixPath

EPOCH = (1980, 1, 1, 0, 0, 0)  # zipfile's earliest representable timestamp
UNIX = 3  # ZipInfo.create_system for Unix, so readers honour external_attr's mode bits
LINK_MODE = stat.S_IFLNK | 0o777
FILE_MODE = stat.S_IFREG | 0o644
EXEC_MODE = stat.S_IFREG | 0o755


def _members(root: Path) -> list[tuple[str, Path]]:
    out = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        # A symlink to a directory is listed in dirnames; os.walk does not descend into it
        # (followlinks=False), and it must be stored as a link, so it is collected here.
        for name in dirnames + filenames:
            path = here / name
            if path.is_symlink() or path.is_file():
                out.append((path.relative_to(root).as_posix(), path))
    return sorted(out)


def _inside(path: str, root: str) -> bool:
    """True when `path` is `root` or lies under it. Both must be absolute and already resolved.
    commonpath compares whole components, so /a/bc is not inside /a/b."""
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:  # different drives (Windows) or a mix of absolute and relative
        return False


def _check_link(name: str, path: Path, root: Path) -> str:
    """Refuse a symlink that would be dead once unpacked: an absolute one, or one that resolves
    outside `root`, whether lexically (a/b -> ../../x) or only physically (through another link).
    Returns the target it checked, so the caller stores exactly that."""
    target = os.readlink(path)
    if posixpath.isabs(target) or os.path.isabs(target):
        raise ValueError(f"{name} is an absolute symlink ({target!r}); refusing to zip it")
    lexical = posixpath.normpath(posixpath.join(posixpath.dirname(name), target))
    real_root = os.path.realpath(root)
    if (
        lexical == ".."
        or lexical.startswith("../")
        or not _inside(os.path.realpath(path), real_root)
    ):
        raise ValueError(f"{name} links outside {root} ({target!r}); refusing to zip it")
    return target


def _info(name: str, mode: int, compress: bool) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=EPOCH)
    info.create_system = UNIX
    info.external_attr = mode << 16
    info.compress_type = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    return info


def write_zip(root: Path, out: Path, extra: dict[str, bytes] | None = None) -> dict[str, int]:
    """Zip every file and symlink under `root` into `out`, plus `extra` (name -> bytes) as regular
    files. Returns {"files": n, "links": n}. Refuses a name `extra` shares with the tree, and a
    symlink that is absolute or resolves outside `root` (nothing is written when it refuses)."""
    root, out = Path(root), Path(out)
    members = _members(root)
    names = {name for name, _ in members}
    for name in extra or {}:
        if name in names:
            raise ValueError(f"{name} is already in {root}")
    entries: list[tuple[str, int, bytes]] = []
    for name, path in members:
        if path.is_symlink():
            entries.append((name, LINK_MODE, _check_link(name, path, root).encode()))
        else:
            mode = EXEC_MODE if path.stat().st_mode & 0o111 else FILE_MODE
            entries.append((name, mode, path.read_bytes()))
    for name, data in (extra or {}).items():
        entries.append((name, FILE_MODE, data))
    entries.sort(key=lambda e: e[0])
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists() or out.is_symlink():
        out.unlink()
    with zipfile.ZipFile(out, "w") as zf:
        for name, mode, data in entries:
            zf.writestr(_info(name, mode, compress=not stat.S_ISLNK(mode)), data)
    links = sum(1 for _, mode, _ in entries if stat.S_ISLNK(mode))
    return {"files": len(entries) - links, "links": links}


def mode_of(info: zipfile.ZipInfo) -> int:
    return info.external_attr >> 16


def is_link(info: zipfile.ZipInfo) -> bool:
    return stat.S_ISLNK(mode_of(info))


def _safe_name(name: str) -> PurePosixPath:
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or not p.parts:
        raise ValueError(f"unsafe zip entry name: {name!r}")
    return p


def extract_zip(zip_path: Path, dest: Path) -> None:
    """Unpack `zip_path` into `dest`, recreating symlinks as links (zipfile.extractall writes a
    link's target as a file's content). Refuses absolute names and `..`, and nothing it writes can
    land outside `dest`: a link entry may not be absolute or resolve outside `dest`, an entry may
    not sit under a link that does, and an entry may not repeat a name already extracted (a real
    directory entry may repeat a directory, which changes nothing). Every link is checked again
    after the last entry, because a later link can change where an earlier one resolves. `dest`
    must be a fresh (empty or new) directory, since any name that already exists is refused."""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    root = os.path.realpath(dest)
    created: list[tuple[str, str, Path]] = []  # (entry name, link target, path) of each link made
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            rel = _safe_name(info.filename)
            target = dest.joinpath(*rel.parts)
            # Resolve the parent's links BEFORE mkdir: mkdir(parents=True) through a link that
            # points outside would itself create directories outside.
            real_parent = os.path.realpath(target.parent)
            if not _inside(real_parent, root):
                raise ValueError(
                    f"zip entry {info.filename!r} would be written outside {dest} (through a link)"
                )
            if info.is_dir():
                if os.path.lexists(target) and (target.is_symlink() or not target.is_dir()):
                    raise ValueError(
                        f"zip entry {info.filename!r} collides with something already extracted"
                    )
                target.mkdir(parents=True, exist_ok=True)
                continue
            if os.path.lexists(target):
                raise ValueError(
                    f"zip entry {info.filename!r} collides with something already extracted"
                )
            data = zf.read(info)
            if is_link(info):
                link_target = data.decode()
                if posixpath.isabs(link_target) or os.path.isabs(link_target):
                    raise ValueError(
                        f"zip entry {info.filename!r} is an absolute symlink ({link_target!r})"
                    )
                resolved = os.path.realpath(os.path.join(real_parent, link_target))
                if not _inside(resolved, root):
                    raise ValueError(
                        f"zip entry {info.filename!r} links outside {dest} ({link_target!r})"
                    )
                target.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(link_target, target)
                created.append((info.filename, link_target, target))
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                os.chmod(target, (mode_of(info) & 0o777) or 0o644)
    # Each link was checked against the tree as it stood when it was created, so a hostile order
    # ("l -> m/.." then "m -> .") leaves one resolving outside. Check them all against the final
    # tree.
    for name, link_target, path in created:
        if not _inside(os.path.realpath(path), root):
            raise ValueError(
                f"zip entry {name!r} links outside {dest} once every entry is extracted"
                f" ({link_target!r})"
            )


def _parse_extra(arg: str) -> tuple[str, str] | None:
    """`--extra=NAME=PATH` as (NAME, PATH); None for anything else, including an empty NAME or PATH."""
    if not arg.startswith("--extra="):
        return None
    name, sep, path = arg.removeprefix("--extra=").partition("=")
    return (name, path) if sep and name and path else None


def main(argv: list[str]) -> int:
    parsed = [_parse_extra(a) for a in argv[2:]]
    if len(argv) < 2 or None in parsed:
        print("usage: zipwriter.py <directory> <out.zip> [--extra=NAME=PATH ...]", file=sys.stderr)
        return 2
    extra = {name: Path(path).read_bytes() for name, path in parsed}
    stats = write_zip(Path(argv[0]), Path(argv[1]), extra=extra or None)
    print(f"{argv[1]}: {stats['files']} files, {stats['links']} symlinks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
