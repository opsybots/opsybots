# SPDX-License-Identifier: Apache-2.0
"""Compare two customer web.zip builds after normalizing named per-build fields (customer-edition
release engineering spec 4.8).

The agent and jobs zips reproduce byte for byte. The web zip does not, because Next draws its
preview-mode keys at random on every build; web-nondeterminism.json names each such field by file
and JSON pointer, with the reason. Those fields are blanked in both zips. A JSON file named by a rule
is then compared as parsed JSON: its values and key order must match, its whitespace does not. Every
other entry is compared byte for byte. Names must match exactly, with the same kinds (file or link)
and modes. The archive comment, entry order, compression and times are not compared, because the
writer fixes them. Anything else is a difference and fails.

    python3 tools/release/compare_web.py <a/web.zip> <b/web.zip>
"""

from __future__ import annotations

import argparse
import json
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
RULES = HERE / "web-nondeterminism.json"


def load_rules(path: Path = RULES) -> list[dict]:
    doc = json.loads(Path(path).read_text())
    if doc.get("schema") != 1:
        raise ValueError(f"{path}: unknown schema")
    for f in doc["fields"]:
        if not f.get("reason"):
            raise ValueError(f"{path}: every field needs a reason ({f})")
    return doc["fields"]


def _blank(doc, pointer: str, where: str):
    parts = [p.replace("~1", "/").replace("~0", "~") for p in pointer.split("/")[1:]]
    try:
        node = doc
        for p in parts[:-1]:
            node = node[p]
        if parts[-1] not in node:
            raise KeyError(parts[-1])
        node[parts[-1]] = ""
    except (KeyError, TypeError, IndexError) as e:
        msg = f"{where}: {pointer} is not there; web-nondeterminism.json is out of date"
        raise KeyError(msg) from e
    return doc


def _normalized(zf: zipfile.ZipFile, rules: list[dict]) -> dict[str, tuple[int, bytes]]:
    by_file: dict[str, list[str]] = {}
    for r in rules:
        by_file.setdefault(r["file"], []).append(r["pointer"])
    out = {}
    for info in zf.infolist():
        if info.filename in out:
            raise ValueError(f"{info.filename}: repeated in the zip")
        data = zf.read(info)
        if info.filename in by_file:
            doc = json.loads(data)
            for pointer in by_file[info.filename]:
                doc = _blank(doc, pointer, info.filename)
            data = json.dumps(doc).encode()
        out[info.filename] = (info.external_attr >> 16, data)
    for file in by_file:
        if file not in out:
            raise KeyError(f"{file} is not in the zip; web-nondeterminism.json is out of date")
    return out


def compare(a: Path, b: Path, rules: list[dict]) -> list[str]:
    with zipfile.ZipFile(a) as za, zipfile.ZipFile(b) as zb:
        na, nb = _normalized(za, rules), _normalized(zb, rules)
    diffs = []
    for name in sorted(set(na) | set(nb)):
        if name not in nb:
            diffs.append(f"{name}: only in {a}")
        elif name not in na:
            diffs.append(f"{name}: only in {b}")
        elif na[name][0] != nb[name][0]:
            diffs.append(f"{name}: mode {na[name][0]:o} != {nb[name][0]:o}")
        elif na[name][1] != nb[name][1]:
            diffs.append(f"{name}: content differs")
    return diffs


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("a", type=Path)
    ap.add_argument("b", type=Path)
    ap.add_argument("--rules", type=Path, default=RULES)
    args = ap.parse_args(argv)
    diffs = compare(args.a, args.b, load_rules(args.rules))
    for d in diffs:
        print(f"DIFF {d}", file=sys.stderr)
    if not diffs:
        print("OK: identical once the named per-build fields are blanked")
    return 1 if diffs else 0


if __name__ == "__main__":
    raise SystemExit(main())
