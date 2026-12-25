# SPDX-License-Identifier: Apache-2.0
"""CLI factory for per-agent suppression management.

Each agent exposes a thin wrapper:

    # in agents/<agent>/src/<agent>/suppress.py
    from opsybots_agents.suppress_cli import build_main
    from . import AGENT_ID

    main = build_main(AGENT_ID, description="<Agent Title> suppressions CLI")
    if __name__ == "__main__":
        main()
"""

from __future__ import annotations

import argparse
import os
import re
from datetime import date, datetime, timedelta, timezone
from typing import Callable

import boto3

from . import suppressions as supp


def _resolve_added_by(explicit: str | None) -> str:
    if explicit:
        return explicit
    return os.environ.get("USER") or os.environ.get("LOGNAME") or "unknown"


def _resolve_expires(value: str) -> str | None:
    if value.lower() in {"never", "none"}:
        return None
    m = re.fullmatch(r"(\d+)\s*([dwmy])", value.strip().lower())
    if m:
        n = int(m.group(1))
        unit = m.group(2)
        days = {"d": n, "w": n * 7, "m": n * 30, "y": n * 365}[unit]
        return (datetime.now(timezone.utc).date() + timedelta(days=days)).isoformat()
    date.fromisoformat(value)
    return value


def build_main(agent_id: str, description: str | None = None) -> Callable[[], None]:
    desc = description or f"{agent_id} suppressions CLI"

    def cmd_list(args) -> None:
        s3 = boto3.client("s3")
        doc = supp.load(args.bucket, agent_id, s3=s3)
        if not doc.suppressions:
            print(f"No suppressions in s3://{args.bucket}/{supp.s3_key_for(agent_id)}")
            return
        today = datetime.now(timezone.utc).date()
        print(f"updated_at={doc.updated_at}")
        for s in doc.suppressions:
            status = "active"
            if s.expires_at:
                try:
                    exp = date.fromisoformat(s.expires_at)
                    days_left = (exp - today).days
                    status = (
                        f"expires {s.expires_at} (in {days_left}d)"
                        if days_left >= 0
                        else f"EXPIRED {s.expires_at}"
                    )
                except ValueError:
                    pass
            scope = "whole" if not s.resource_ids else f"partial ({len(s.resource_ids)} ids)"
            print(f"  {s.finding_id:50s}  mode={s.mode:4s}  scope={scope:20s}  {status}")
            print(f"    by={s.added_by}  added={s.added_at}  reason={s.reason}")

    def cmd_add(args) -> None:
        s3 = boto3.client("s3")
        doc = supp.load(args.bucket, agent_id, s3=s3)
        finding_id = args.finding_id
        resource_ids = (
            [r.strip() for r in args.resource_ids.split(",")] if args.resource_ids else None
        )
        new = supp.Suppression(
            finding_id=finding_id,
            mode=args.mode,
            resource_ids=resource_ids,
            reason=args.reason,
            added_by=_resolve_added_by(args.added_by),
            added_at=datetime.now(timezone.utc).date().isoformat(),
            expires_at=_resolve_expires(args.expires),
        )
        if not args.allow_duplicate:
            for existing in doc.suppressions:
                same_id = existing.finding_id == new.finding_id
                same_scope = (existing.resource_ids or None) == (new.resource_ids or None)
                if same_id and same_scope:
                    raise SystemExit(
                        f"A suppression for {new.finding_id} with the same scope already exists. "
                        "Use --allow-duplicate to add anyway, or remove the existing one first."
                    )
        doc.suppressions.append(new)
        supp.save(args.bucket, agent_id, doc, s3=s3)
        print(
            f"Added suppression: {new.finding_id} (mode={new.mode}, expires={new.expires_at or 'never'})"
        )

    def cmd_remove(args) -> None:
        s3 = boto3.client("s3")
        doc = supp.load(args.bucket, agent_id, s3=s3)
        before = len(doc.suppressions)
        doc.suppressions = [s for s in doc.suppressions if s.finding_id != args.finding_id]
        removed = before - len(doc.suppressions)
        if removed == 0:
            print(f"No suppressions matched finding_id={args.finding_id}")
            return
        supp.save(args.bucket, agent_id, doc, s3=s3)
        print(f"Removed {removed} suppression(s) for {args.finding_id}")

    def main() -> None:
        common = argparse.ArgumentParser(add_help=False)
        common.add_argument(
            "--bucket", default=os.environ.get("FINDINGS_BUCKET", "opsybots-agent-findings")
        )

        p = argparse.ArgumentParser(description=desc, parents=[common])
        sub = p.add_subparsers(dest="command", required=True)

        pl = sub.add_parser("list", help="List current suppressions", parents=[common])
        pl.set_defaults(func=cmd_list)

        pa = sub.add_parser("add", help="Add a suppression", parents=[common])
        pa.add_argument("finding_id")
        pa.add_argument("--reason", required=True)
        pa.add_argument("--mode", choices=["ack", "drop"], default="ack")
        pa.add_argument(
            "--resource-ids", default=None, help="Comma-separated list (partial suppression)"
        )
        pa.add_argument(
            "--expires", default="90d", help="ISO date or duration (e.g. 90d, 6m, never)"
        )
        pa.add_argument("--added-by", default=None)
        pa.add_argument("--allow-duplicate", action="store_true")
        pa.set_defaults(func=cmd_add)

        pr = sub.add_parser(
            "remove", help="Remove all suppressions for a finding_id", parents=[common]
        )
        pr.add_argument("finding_id")
        pr.set_defaults(func=cmd_remove)

        args = p.parse_args()
        args.func(args)

    return main
