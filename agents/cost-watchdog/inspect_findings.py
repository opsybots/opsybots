# SPDX-License-Identifier: Apache-2.0
import json
import sys

for path in sys.argv[1:]:
    d = json.load(open(path))
    print(f"\n=== {path} ===")
    print(
        f"  status={d['run_status']} region={d['scope']['aws_region']} count={d['summary']['findings_count']}"
    )
    print(f"  headline: {d['summary']['headline']}")
    for f in d["findings"]:
        impact = f["recommendation"]["estimated_impact_usd_monthly"] or 0
        print(f"    [{f['severity']:>8}] {f['finding_id']:38s} {impact:>+8.2f}/mo  {f['title']}")
