# SPDX-License-Identifier: Apache-2.0
"""AWS Transfer Family servers: does an SFTP server offer an ML-KEM key exchange."""

from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..inventory import InventoryItem
from ..severity import ENDPOINT_KEY_EXCHANGE
from ._common import _candidate

CHECK_TRANSFER = "transfer_key_exchange"
PQ_POLICY = "TransferSecurityPolicy-2025-03"


def _item(region, rid, value, status, exposure, note) -> InventoryItem:
    return InventoryItem(
        check=CHECK_TRANSFER,
        surface="transfer-server",
        region=region,
        resource_id=rid,
        setting="SecurityPolicyName",
        value=value,
        status=status,
        exposure=exposure,
        note=note,
    )


def _is_public(server: dict) -> bool:
    details = server.get("EndpointDetails") or {}
    return server.get("EndpointType") == "PUBLIC" or bool(details.get("AddressAllocationIds"))


def scan_transfer_key_exchange(
    region: str, transfer, inventory: list[InventoryItem]
) -> list[Finding]:
    try:
        summaries = [
            s
            for page in transfer.get_paginator("list_servers").paginate()
            for s in page.get("Servers", []) or []
        ]
    except ClientError as e:
        if skip_if_refused(e, "transfer:ListServers"):
            return []
        raise
    policies: dict[str, list[str]] = {}
    policy_read_refused = False
    gaps: list[dict] = []
    for summary in summaries:
        try:
            server = transfer.describe_server(ServerId=summary["ServerId"]).get("Server") or {}
        except ClientError as e:
            if skip_if_refused(e, "transfer:DescribeServer"):
                continue
            raise
        rid = server.get("Arn") or summary.get("Arn") or summary["ServerId"]
        exposure = "public" if _is_public(server) else "internal"
        policy = server.get("SecurityPolicyName") or ""
        if "SFTP" not in (server.get("Protocols") or []):
            inventory.append(
                _item(
                    region,
                    rid,
                    policy or None,
                    "inventory",
                    exposure,
                    "No SFTP protocol, so no SSH key exchange to grade.",
                )
            )
            continue
        if not policy:
            inventory.append(
                _item(region, rid, None, "inventory", exposure, "Security policy not reported.")
            )
            continue
        if policy_read_refused:
            continue  # recorded once below; the same read would be refused for every server
        if policy not in policies:
            try:
                sp = transfer.describe_security_policy(SecurityPolicyName=policy)
            except ClientError as e:
                if skip_if_refused(e, "transfer:DescribeSecurityPolicy"):
                    policy_read_refused = True
                    continue
                raise
            policies[policy] = (sp.get("SecurityPolicy") or {}).get("SshKexs") or []
        ready = any("mlkem" in k.lower() for k in policies[policy])
        inventory.append(
            _item(
                region,
                rid,
                policy or None,
                "ready" if ready else "gap",
                exposure,
                "Policy offers an ML-KEM SSH key exchange."
                if ready
                else f"Policy has no ML-KEM key exchange; move to {PQ_POLICY}.",
            )
        )
        if not ready:
            gaps.append({"resource_id": rid, "policy": policy, "exposure": exposure})
    if not gaps:
        return []
    n = len(gaps)
    acute = any(g["exposure"] == "public" for g in gaps)
    return [
        _candidate(
            finding_id=f"qr-transfer-classical-{region}",
            severity_str=ENDPOINT_KEY_EXCHANGE.severity(n, acute=acute),
            title=f"{n} Transfer Family SFTP server(s) offer only classical SSH key exchange",
            description=(
                f"{n} SFTP server(s) use a security policy with no ML-KEM key exchange, so "
                "recorded sessions stay exposed to later decryption by a future quantum computer."
                + (" At least one is internet-facing." if acute else "")
            ),
            resource_type="aws:transfer:server",
            resource_ids=[g["resource_id"] for g in gaps],
            region=region,
            evidence_query="transfer:DescribeServer + DescribeSecurityPolicy (SshKexs)",
            evidence_raw=gaps,
            rec_summary=(
                f"Set each server's security policy to {PQ_POLICY}. CloudFormation's default "
                "policy, TransferSecurityPolicy-2018-11, has no ML-KEM."
            ),
            tags=["post-quantum", "ssh", "transfer"],
            metadata=ENDPOINT_KEY_EXCHANGE.with_ceiling({"public": acute}),
        )
    ]
