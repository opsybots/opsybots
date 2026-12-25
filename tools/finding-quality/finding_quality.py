#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline finding-quality analyzer.

Reads agent run documents and reports severity distribution and clustering ratios per agent.
Read-only. No Bedrock, no writes, no AWS mutations.

  python3 finding_quality.py --dir ./corpus
  python3 finding_quality.py --bucket my-agent-findings --profile my-profile
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import sys

SEVERITIES = ("critical", "high", "medium", "low", "info")


def load_from_dir(path: pathlib.Path) -> list[dict]:
    runs = []
    for f in sorted(path.rglob("*.json")):
        try:
            runs.append(json.loads(f.read_text()))
        except (json.JSONDecodeError, OSError) as exc:
            print(f"skipping {f}: {exc}", file=sys.stderr)
    return runs


def load_from_bucket(bucket: str, profile: str | None, prefix: str) -> list[dict]:
    import boto3

    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    s3 = session.client("s3")
    runs = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if not key.endswith(".json") or key.startswith("_"):
                continue
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            try:
                runs.append(json.loads(body))
            except json.JSONDecodeError as exc:
                print(f"skipping {key}: {exc}", file=sys.stderr)
    return runs


def latest_per_region(runs: list[dict]) -> list[dict]:
    """One run per (agent, region), the most recent. Weekly reruns otherwise inflate every count."""
    best: dict[tuple[str, str], dict] = {}
    for r in runs:
        key = (r.get("agent_id", "?"), (r.get("scope") or {}).get("aws_region", "?"))
        if key not in best or r.get("run_started_at", "") > best[key].get("run_started_at", ""):
            best[key] = r
    return list(best.values())


def report(runs: list[dict]) -> None:
    by_agent: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    resources: dict[str, set] = collections.defaultdict(set)
    rows: collections.Counter = collections.Counter()
    capped: collections.Counter = collections.Counter()

    for r in runs:
        agent = r.get("agent_id", "?")
        for f in r.get("findings", []):
            by_agent[agent][f.get("severity", "?")] += 1
            rows[agent] += 1
            for rid in (f.get("resource") or {}).get("ids", []):
                resources[agent].add(rid)
            if "truncated" in (f.get("tags") or []) or "reconciliation" in (f.get("tags") or []):
                capped[agent] += 1

    header = f"{'agent':22}" + "".join(f"{s[:4]:>7}" for s in SEVERITIES)
    print(header + f"{'total':>8}{'%crit':>8}{'rows/res':>10}{'capnotes':>10}")
    print("-" * len(header + f"{'total':>8}{'%crit':>8}{'rows/res':>10}{'capnotes':>10}"))
    for agent in sorted(by_agent):
        counts = by_agent[agent]
        total = sum(counts.values())
        pct = (100.0 * counts["critical"] / total) if total else 0.0
        nres = len(resources[agent]) or 1
        line = f"{agent:22}" + "".join(f"{counts[s]:>7}" for s in SEVERITIES)
        print(f"{line}{total:>8}{pct:>7.1f}%{rows[agent] / nres:>10.2f}{capped[agent]:>10}")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--dir", type=pathlib.Path, help="directory of run JSON documents")
    src.add_argument("--bucket", help="findings bucket name")
    p.add_argument("--profile", help="AWS profile, only with --bucket")
    p.add_argument("--prefix", default="agent_id=", help="key prefix, only with --bucket")
    p.add_argument(
        "--all-runs",
        action="store_true",
        help="count every run instead of the latest per agent and region",
    )
    args = p.parse_args()

    if args.dir:
        runs = load_from_dir(args.dir)
    else:
        runs = load_from_bucket(args.bucket, args.profile, args.prefix)
    if not args.all_runs:
        runs = latest_per_region(runs)
    print(f"{len(runs)} run document(s)\n")
    report(runs)


if __name__ == "__main__":
    main()
