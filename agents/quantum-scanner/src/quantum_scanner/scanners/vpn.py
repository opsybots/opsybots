# SPDX-License-Identifier: Apache-2.0
"""VPN tunnels: does a site-to-site tunnel add an ML-KEM key exchange (RFC 9370)."""

from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..inventory import InventoryItem
from ..severity import VPN_KEY_EXCHANGE
from ._common import _candidate

CHECK_VPN = "vpn_key_exchange"
ML_KEM_METHODS = {35, 36, 37}


def _item(region, surface, rid, setting, value, status, note) -> InventoryItem:
    return InventoryItem(
        check=CHECK_VPN,
        surface=surface,
        region=region,
        resource_id=rid,
        setting=setting,
        value=value,
        status=status,
        exposure="n/a",
        note=note,
    )


def _methods(rounds) -> list[int]:
    out: list[int] = []
    for r in rounds or []:
        for m in r.get("KeyExchangeMethods") or []:
            if isinstance(m.get("Value"), int):
                out.append(m["Value"])
    return out


def _tunnel_ready(tunnel: dict) -> bool:
    return all(
        ML_KEM_METHODS & set(_methods(tunnel.get(key)))
        for key in ("Phase1AdditionalKeyExchanges", "Phase2AdditionalKeyExchanges")
    )


def _read_connections(region: str, ec2, inventory: list[InventoryItem]) -> list[dict]:
    gaps: list[dict] = []
    try:
        conns = ec2.describe_vpn_connections().get("VpnConnections", []) or []
    except ClientError as e:
        if skip_if_refused(e, "ec2:DescribeVpnConnections"):
            return gaps
        raise
    for c in conns:
        if c.get("State") in ("deleting", "deleted"):
            continue
        rid = c["VpnConnectionId"]
        tunnels = (c.get("Options") or {}).get("TunnelOptions") or []
        # Evidence is built from the key-exchange fields only; the response also carries the
        # pre-shared keys and the customer gateway configuration, which are never copied.
        summary = [
            {
                "phase1": _methods(t.get("Phase1AdditionalKeyExchanges")),
                "phase2": _methods(t.get("Phase2AdditionalKeyExchanges")),
                "ike_versions": [v.get("Value") for v in t.get("IkeVersions") or []],
            }
            for t in tunnels
        ]
        ready = bool(tunnels) and all(_tunnel_ready(t) for t in tunnels)
        inventory.append(
            _item(
                region,
                "vpn-connection",
                rid,
                "AdditionalKeyExchanges",
                "ML-KEM on every tunnel" if ready else "classical",
                "ready" if ready else "gap",
                "Every tunnel adds an ML-KEM key exchange in both phases."
                if ready
                else "Not every tunnel adds an ML-KEM key exchange in both phases; the "
                "customer gateway must support RFC 9370.",
            )
        )
        if not ready:
            gaps.append({"resource_id": rid, "category": c.get("Category"), "tunnels": summary})
    return gaps


def _read_client_vpn(region: str, ec2, inventory: list[InventoryItem]) -> None:
    try:
        eps = [
            e
            for page in ec2.get_paginator("describe_client_vpn_endpoints").paginate()
            for e in page.get("ClientVpnEndpoints", []) or []
        ]
    except ClientError as e:
        if skip_if_refused(e, "ec2:DescribeClientVpnEndpoints"):
            return
        raise
    for ep in eps:
        inventory.append(
            _item(
                region,
                "client-vpn-endpoint",
                ep["ClientVpnEndpointId"],
                "AdditionalKeyExchanges",
                None,
                "inventory",
                "Depends on AWS client 6.0.0 or later.",
            )
        )


def scan_vpn_key_exchange(region: str, ec2, inventory: list[InventoryItem]) -> list[Finding]:
    gaps = _read_connections(region, ec2, inventory)
    _read_client_vpn(region, ec2, inventory)
    if not gaps:
        return []
    n = len(gaps)
    return [
        _candidate(
            finding_id=f"qr-vpn-classical-{region}",
            severity_str=VPN_KEY_EXCHANGE.severity(n, acute=False),
            title=f"{n} site-to-site VPN connection(s) have no ML-KEM key exchange on every tunnel",
            description=(
                f"{n} VPN connection(s) do not add an ML-KEM key exchange in both IKE phases on "
                "every tunnel, so recorded tunnel traffic stays exposed to later decryption by "
                "a future quantum computer."
            ),
            resource_type="aws:ec2:vpn-connection",
            resource_ids=[g["resource_id"] for g in gaps],
            region=region,
            evidence_query="ec2:DescribeVpnConnections (Phase1/Phase2AdditionalKeyExchanges)",
            evidence_raw=gaps,
            rec_summary=(
                "Add an ML-KEM additional key exchange (method 35, 36 or 37) to both phases of "
                "every tunnel. The customer gateway must support RFC 9370."
            ),
            tags=["post-quantum", "vpn"],
            metadata=VPN_KEY_EXCHANGE.with_ceiling({"public": False}),
        )
    ]
