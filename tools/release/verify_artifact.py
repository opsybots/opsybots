# SPDX-License-Identifier: Apache-2.0
"""Relate a signed zip to the unsigned build it was made from (customer-edition release engineering
spec 4.8).

A signed zip must hold exactly the unsigned build's entries, byte for byte (link targets included),
plus the signature and nothing else. Where Signer puts the signature is not documented; probe 1
recorded it in signature-format.json beside this file:

    {
      "schema": 1,
      "signatureEntries": ["<regex>", ...],  # entry names the signed zip adds, fully matched
      "commentCarriesSignature": false,      # whether the archive comment changes
      "modesPreserved": true                 # whether Signer keeps each entry's mode bits
    }

A signed zip passes when every unsigned entry is present with the same content (and, where
modesPreserved, the same mode), every added entry matches a signatureEntries pattern, every
recorded signatureEntries pattern must be matched by an added entry (a directory entry alone is
not the signature), and the signature is present in the recorded place. Used by publish.py on
every zip it signs or reuses, by the canary, and by anyone holding a published pair:

    python3 tools/release/verify_artifact.py --signed x.zip --unsigned x.unsigned.zip
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
FORMAT = HERE / "signature-format.json"


def load_format(path: Path = FORMAT) -> dict:
    fmt = json.loads(Path(path).read_text())
    if fmt.get("schema") != 1:
        raise ValueError(f"{path}: unknown schema {fmt.get('schema')!r}")
    return fmt


def _entries(zf: zipfile.ZipFile) -> dict[str, zipfile.ZipInfo]:
    out: dict[str, zipfile.ZipInfo] = {}
    for info in zf.infolist():
        if info.filename in out:
            raise ValueError(f"duplicate entry {info.filename}")
        out[info.filename] = info
    return out


def verify(signed: Path, unsigned: Path, fmt: dict) -> list[str]:
    """Problems with `signed` as a signature of `unsigned`; empty means it passes."""
    problems: list[str] = []
    patterns = [re.compile(p) for p in fmt.get("signatureEntries", [])]
    zs = None
    try:
        zs = zipfile.ZipFile(signed)
        zu = zipfile.ZipFile(unsigned)
    except (zipfile.BadZipFile, OSError) as e:
        if zs is not None:  # the signed zip opened and the unsigned one did not: close the first handle
            zs.close()
        return [f"not a zip: {e}"]
    with zs, zu:
        try:
            s, u = _entries(zs), _entries(zu)
        except ValueError as e:
            return [str(e)]
        for name, info in u.items():
            other = s.get(name)
            if other is None:
                problems.append(f"{name}: missing from the signed zip")
                continue
            if zs.read(other) != zu.read(info):
                problems.append(f"{name}: content differs")
            if fmt.get("modesPreserved", True) and (other.external_attr >> 16) != (info.external_attr >> 16):
                problems.append(f"{name}: mode {other.external_attr >> 16:o} != {info.external_attr >> 16:o}")
        added = sorted(set(s) - set(u))
        for name in added:
            if not any(p.fullmatch(name) for p in patterns):
                problems.append(f"{name}: added by signing but not a recorded signature entry")
        if zu.comment:
            problems.append("the unsigned build carries an archive comment")
        comment_changed = zs.comment != zu.comment
        if comment_changed and not fmt.get("commentCarriesSignature", False):
            problems.append("the archive comment changed, which the recorded format does not do")
        # Every recorded signature entry must be there: probe 1 recorded a directory entry and the
        # .SF file, and the directory alone is not a signature.
        has_signature = (bool(patterns) and all(any(p.fullmatch(n) for n in added) for p in patterns)) or (
            comment_changed and fmt.get("commentCarriesSignature", False)
        )
        if not has_signature:
            problems.append("no signature where the recorded format puts it")
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--signed", required=True, type=Path)
    ap.add_argument("--unsigned", required=True, type=Path)
    ap.add_argument("--format", type=Path, default=FORMAT)
    args = ap.parse_args(argv)
    problems = verify(args.signed, args.unsigned, load_format(args.format))
    for p in problems:
        print(f"FAIL {args.signed.name}: {p}", file=sys.stderr)
    if not problems:
        print(f"OK {args.signed.name}: the unsigned build's entries, byte for byte, plus the signature")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
