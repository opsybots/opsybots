# SPDX-License-Identifier: Apache-2.0
"""Private CAs and ACM certificates: classical signature keys and Chrome's P-256 distrust date."""

from __future__ import annotations

from datetime import datetime, timezone

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..inventory import InventoryItem
from ..severity import (
    CHROME_P256_DISTRUST,
    PUBLIC_CERT_P256,
    SIGNATURE_KEYS,
    chrome_deadline_severity,
)
from ._common import _candidate

CHECK_PRIVATE_CA = "private_ca_algorithms"
CHECK_ACM = "public_cert_p256_chains"
ACM_KEY_TYPES = [
    "RSA_1024",
    "RSA_2048",
    "RSA_3072",
    "RSA_4096",
    "EC_prime256v1",
    "EC_secp384r1",
    "EC_secp521r1",
]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _item(check, surface, region, rid, setting, value, status, note, deadline=None):
    return InventoryItem(
        check=check,
        surface=surface,
        region=region,
        resource_id=rid,
        setting=setting,
        value=value,
        status=status,
        exposure="n/a",
        note=note,
        deadline=deadline,
    )


def scan_private_ca_algorithms(
    region: str, acmpca, inventory: list[InventoryItem]
) -> list[Finding]:
    try:
        cas = [
            c
            for page in acmpca.get_paginator("list_certificate_authorities").paginate()
            for c in page.get("CertificateAuthorities", []) or []
        ]
    except ClientError as e:
        if skip_if_refused(e, "acm-pca:ListCertificateAuthorities"):
            return []
        raise
    gaps: list[dict] = []
    for ca in cas:
        rid = ca["Arn"]
        alg = (ca.get("CertificateAuthorityConfiguration") or {}).get("KeyAlgorithm") or ""
        if ca.get("Status") == "ACTIVE" and not alg:
            inventory.append(
                _item(
                    CHECK_PRIVATE_CA,
                    "private-ca",
                    region,
                    rid,
                    "KeyAlgorithm",
                    None,
                    "inventory",
                    "Algorithm not reported.",
                )
            )
        elif ca.get("Status") != "ACTIVE":
            inventory.append(
                _item(
                    CHECK_PRIVATE_CA,
                    "private-ca",
                    region,
                    rid,
                    "KeyAlgorithm",
                    alg,
                    "inventory",
                    "The CA is not active.",
                )
            )
        elif alg.startswith("ML_DSA_"):
            inventory.append(
                _item(
                    CHECK_PRIVATE_CA,
                    "private-ca",
                    region,
                    rid,
                    "KeyAlgorithm",
                    alg,
                    "ready",
                    "ML-DSA signing key.",
                )
            )
        else:
            inventory.append(
                _item(
                    CHECK_PRIVATE_CA,
                    "private-ca",
                    region,
                    rid,
                    "KeyAlgorithm",
                    alg,
                    "signature",
                    "Classical CA signing key.",
                )
            )
            gaps.append({"resource_id": rid, "key_algorithm": alg, "type": ca.get("Type")})
    if not gaps:
        return []
    n = len(gaps)
    return [
        _candidate(
            finding_id=f"qr-private-ca-classical-{region}",
            severity_str=SIGNATURE_KEYS.severity(n, acute=False),
            title=f"{n} private CA(s) sign with a classical algorithm",
            description=(
                f"{n} active private certificate authority(ies) use an RSA or elliptic-curve "
                "key, so certificates they issue could be forged once a quantum computer can "
                "break the algorithm."
            ),
            resource_type="aws:acm-pca:certificate-authority",
            resource_ids=[g["resource_id"] for g in gaps],
            region=region,
            evidence_query="acm-pca:ListCertificateAuthorities (KeyAlgorithm, Status)",
            evidence_raw=gaps,
            rec_summary=(
                "Create a new CA with an ML-DSA key algorithm (AWS Private CA offers ML_DSA_44, "
                "ML_DSA_65 and ML_DSA_87) and issue long-lived certificates from it once the "
                "relying parties accept ML-DSA."
            ),
            tags=["post-quantum", "certificate", "private-ca"],
            metadata=SIGNATURE_KEYS.with_ceiling({"public": False}),
        )
    ]


def scan_public_cert_p256_chains(region: str, acm, inventory: list[InventoryItem]) -> list[Finding]:
    try:
        certs = [
            c
            for page in acm.get_paginator("list_certificates").paginate(
                Includes={"keyTypes": ACM_KEY_TYPES}
            )
            for c in page.get("CertificateSummaryList", []) or []
        ]
    except ClientError as e:
        if skip_if_refused(e, "acm:ListCertificates"):
            return []
        raise
    deadline = CHROME_P256_DISTRUST.isoformat()
    hits: list[dict] = []
    for c in certs:
        rid = c["CertificateArn"]
        alg = (c.get("KeyAlgorithm") or "").replace("-", "_")
        kind = c.get("Type")
        # An expired, revoked or pending certificate is not serving anyone, whatever InUse says.
        in_use = c.get("Status") == "ISSUED" and bool(c.get("InUse"))

        def item(status, note, d=None, _rid=rid, _alg=alg or None):
            return _item(
                CHECK_ACM, "acm-certificate", region, _rid, "KeyAlgorithm", _alg, status, note, d
            )

        if kind == "PRIVATE" or not in_use:
            inventory.append(item("inventory", "Private, not issued or not in use."))
        elif kind == "IMPORTED":
            inventory.append(
                item("inventory", "Imported; check the issuing CA's key.")
                if alg == "EC_prime256v1"
                else item("inventory", "Imported certificate.")
            )
        elif not alg:
            inventory.append(item("inventory", "Algorithm not reported."))
        elif alg == "EC_prime256v1":
            inventory.append(
                item("deadline", "Chrome stops trusting P-256 public chains.", deadline)
            )
            hits.append({"resource_id": rid, "domain": c.get("DomainName"), "key_algorithm": alg})
        else:
            inventory.append(
                item("blocked", "Nothing to do yet: no public post-quantum certificate exists yet.")
            )
    if not hits:
        return []
    n = len(hits)
    days = (CHROME_P256_DISTRUST - _now().date()).days
    if days > 0:
        when = f"which Chrome stops trusting on {deadline}, {days} day(s) from now"
    elif days == 0:
        when = f"which Chrome stops trusting today, {deadline}"
    else:
        when = f"which Chrome has not trusted since {deadline}, {-days} day(s) ago"
    return [
        _candidate(
            finding_id=f"qr-acm-p256-chrome-{region}",
            severity_str=chrome_deadline_severity(days),
            title=(
                f"{n} public ACM certificate(s) use a P-256 key, so likely chain to a P-256 "
                f"authority Chrome distrusts from {deadline}"
            ),
            description=(
                f"{n} Amazon-issued certificate(s) in use have a P-256 key. ACM issues P-256 "
                f"certificates from P-256 certificate authorities, {when}; AWS has not confirmed "
                "each certificate's chain."
            ),
            resource_type="aws:acm:certificate",
            resource_ids=[h["resource_id"] for h in hits],
            region=region,
            evidence_query="acm:ListCertificates (KeyAlgorithm, Type, InUse)",
            evidence_raw=hits,
            rec_summary="Reissue each certificate with an RSA 2048 or P-384 key before the date.",
            tags=["post-quantum", "certificate", "deadline"],
            metadata=PUBLIC_CERT_P256.with_ceiling({"public": True, "deadline": deadline}),
        )
    ]
