# SPDX-License-Identifier: Apache-2.0
import glob
import json
import sys

paths = sorted(glob.glob(f"out/cost-watchdog-{sys.argv[1]}-*.json"))[-2:]
print(f"Comparing two latest runs of {sys.argv[1]}:")
for p in paths:
    print(f"  {p}")
print()
runs = [json.load(open(p)) for p in paths]
ids = sorted({f["finding_id"] for r in runs for f in r["findings"]})
print(
    f"{'finding_id':45s}  {'run-1':>10s}  {'run-2':>10s}  {'sev-1':>8s}  {'sev-2':>8s}  {'tags-1 ↔ tags-2':s}"
)
print("-" * 120)
for fid in ids:
    f1 = next((f for f in runs[0]["findings"] if f["finding_id"] == fid), None)
    f2 = next((f for f in runs[1]["findings"] if f["finding_id"] == fid), None)
    s1 = f1["severity"] if f1 else "—"
    s2 = f2["severity"] if f2 else "—"
    i1 = f1["recommendation"]["estimated_impact_usd_monthly"] if f1 else 0
    i2 = f2["recommendation"]["estimated_impact_usd_monthly"] if f2 else 0
    t1 = set(f1["tags"]) if f1 else set()
    t2 = set(f2["tags"]) if f2 else set()
    diff = "==" if (s1 == s2 and t1 == t2) else "DIFF"
    tags_diff = ""
    if t1 != t2:
        added = t2 - t1
        removed = t1 - t2
        tags_diff = (f" +{sorted(added)}" if added else "") + (
            f" -{sorted(removed)}" if removed else ""
        )
    print(f"{fid:45s}  {i1 or 0:>+10.2f}  {i2 or 0:>+10.2f}  {s1:>8s}  {s2:>8s}  {diff}{tags_diff}")
print()
print("Headlines:")
for i, r in enumerate(runs):
    print(f"  run-{i + 1}: {r['summary']['headline']}")
