# SPDX-License-Identifier: Apache-2.0
"""OpenSearch domains: does the endpoint's TLS policy offer a hybrid post-quantum exchange."""

from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..inventory import InventoryItem
from ..severity import ENDPOINT_KEY_EXCHANGE
from ._common import _candidate

CHECK_OPENSEARCH = "opensearch_key_exchange"
_BATCH = 5


def scan_opensearch_key_exchange(
    region: str, opensearch, inventory: list[InventoryItem]
) -> list[Finding]:
    try:
        names = [
            d["DomainName"] for d in opensearch.list_domain_names().get("DomainNames", []) or []
        ]
    except ClientError as e:
        if skip_if_refused(e, "es:ListDomainNames"):
            return []
        raise
    gaps: list[dict] = []
    for start in range(0, len(names), _BATCH):
        try:
            statuses = (
                opensearch.describe_domains(DomainNames=names[start : start + _BATCH]).get(
                    "DomainStatusList", []
                )
                or []
            )
        except ClientError as e:
            if skip_if_refused(e, "es:DescribeDomains"):
                return _finding(region, gaps)
            raise
        for d in statuses:
            policy = (d.get("DomainEndpointOptions") or {}).get("TLSSecurityPolicy") or ""
            ready = "-PQ-" in policy
            vpc = d.get("VPCOptions") or {}
            exposure = "internal" if vpc else "public"
            rid = d.get("ARN") or d["DomainName"]
            inventory.append(
                InventoryItem(
                    check=CHECK_OPENSEARCH,
                    surface="opensearch-domain",
                    region=region,
                    resource_id=rid,
                    setting="TLSSecurityPolicy",
                    value=policy or None,
                    status="ready" if ready else "gap",
                    exposure=exposure,  # type: ignore[arg-type]
                    note=(
                        "Policy offers a hybrid post-quantum key exchange."
                        if ready
                        else "Policy has no post-quantum key exchange; choose a -PQ- policy."
                    ),
                )
            )
            if not ready:
                gaps.append({"resource_id": rid, "policy": policy, "exposure": exposure})
    return _finding(region, gaps)


def _finding(region: str, gaps: list[dict]) -> list[Finding]:
    if not gaps:
        return []
    n = len(gaps)
    acute = any(g["exposure"] == "public" for g in gaps)
    return [
        _candidate(
            finding_id=f"qr-opensearch-classical-{region}",
            severity_str=ENDPOINT_KEY_EXCHANGE.severity(n, acute=acute),
            title=f"{n} OpenSearch domain(s) negotiate a classical-only key exchange",
            description=(
                f"{n} domain(s) use a TLS security policy without a hybrid post-quantum key "
                "exchange, so recorded traffic stays exposed to later decryption by a future "
                "quantum computer." + (" At least one is publicly reachable." if acute else "")
            ),
            resource_type="aws:opensearch:domain",
            resource_ids=[g["resource_id"] for g in gaps],
            region=region,
            evidence_query="es:DescribeDomains (DomainEndpointOptions.TLSSecurityPolicy)",
            evidence_raw=gaps,
            rec_summary="Move each domain to a TLS security policy whose name contains -PQ-.",
            tags=["post-quantum", "tls", "opensearch"],
            metadata=ENDPOINT_KEY_EXCHANGE.with_ceiling({"public": acute}),
        )
    ]
