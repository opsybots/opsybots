# SPDX-License-Identifier: Apache-2.0
"""KMS customer keys: asymmetric keys that encrypt (harvest now) or sign (forged later)."""

from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..inventory import InventoryItem
from ..severity import KMS_ENCRYPTION_KEYS, SIGNATURE_KEYS
from ._common import _candidate

CHECK_KMS_ENCRYPTION = "kms_encryption_keys"
CHECK_KMS_SIGNING = "kms_signing_keys"
ENCRYPTION_USAGES = {"ENCRYPT_DECRYPT", "KEY_AGREEMENT"}


def _item(check, region, rid, spec, status, note) -> InventoryItem:
    return InventoryItem(
        check=check,
        surface="kms-key",
        region=region,
        resource_id=rid,
        setting="KeySpec",
        value=spec,
        status=status,
        exposure="internal",
        note=note,
    )


def _customer_keys(kms) -> list[dict]:
    try:
        ids = [
            k["KeyId"]
            for page in kms.get_paginator("list_keys").paginate()
            for k in page.get("Keys", []) or []
        ]
    except ClientError as e:
        if skip_if_refused(e, "kms:ListKeys"):
            return []
        raise
    keys: list[dict] = []
    for kid in ids:
        try:
            meta = kms.describe_key(KeyId=kid).get("KeyMetadata") or {}
        except ClientError as e:
            if skip_if_refused(e, "kms:DescribeKey"):
                continue
            raise
        if meta.get("KeyManager") == "CUSTOMER":
            keys.append(meta)
    return keys


def _classical(spec: str) -> bool:
    return spec.startswith(("RSA_", "ECC_")) or spec == "SM2"


def _unclassified_note(enabled: bool, spec: str) -> str:
    """The note for a key neither table grades, which never calls an unknown spec symmetric."""
    if not enabled:
        return "Not enabled."
    if spec == "SYMMETRIC_DEFAULT":
        return "Symmetric key."
    if spec.startswith("HMAC_"):
        return "HMAC key."
    return "Key spec not classified."


def _evidence(k: dict) -> dict:
    return {"resource_id": k["Arn"], "key_spec": k.get("KeySpec"), "key_usage": k.get("KeyUsage")}


def _finding(region, finding_id, rubric, gaps, title, description, rec) -> Finding:
    n = len(gaps)
    return _candidate(
        finding_id=finding_id,
        severity_str=rubric.severity(n, acute=False),
        title=title.format(n=n),
        description=description.format(n=n),
        resource_type="aws:kms:key",
        resource_ids=[g["resource_id"] for g in gaps],
        region=region,
        evidence_query="kms:ListKeys + DescribeKey (KeySpec, KeyUsage, KeyState)",
        evidence_raw=gaps,
        rec_summary=rec,
        tags=["post-quantum", "kms"],
        metadata=rubric.with_ceiling({"public": False}),
    )


def scan_kms_encryption_keys(region: str, kms, inventory: list[InventoryItem]) -> list[Finding]:
    gaps: list[dict] = []
    for k in _customer_keys(kms):
        spec, usage, rid = k.get("KeySpec") or "", k.get("KeyUsage"), k["Arn"]
        enabled = k.get("KeyState") == "Enabled"
        if enabled and usage == "SIGN_VERIFY":
            continue  # the signing check owns it
        if enabled and spec.startswith("ML_KEM_"):
            inventory.append(_item(CHECK_KMS_ENCRYPTION, region, rid, spec, "ready", "ML-KEM key."))
        elif enabled and _classical(spec) and usage in ENCRYPTION_USAGES:
            inventory.append(
                _item(
                    CHECK_KMS_ENCRYPTION,
                    region,
                    rid,
                    spec,
                    "gap",
                    "Classical asymmetric encryption key; data it protects can be harvested now.",
                )
            )
            gaps.append(_evidence(k))
        else:
            inventory.append(
                _item(
                    CHECK_KMS_ENCRYPTION,
                    region,
                    rid,
                    spec or None,
                    "inventory",
                    _unclassified_note(enabled, spec),
                )
            )
    if not gaps:
        return []
    return [
        _finding(
            region,
            finding_id=f"qr-kms-classical-encryption-{region}",
            rubric=KMS_ENCRYPTION_KEYS,
            gaps=gaps,
            title="{n} KMS key(s) encrypt with RSA or elliptic-curve cryptography",
            description="{n} enabled customer KMS key(s) use a classical asymmetric key spec for "
            "encryption or key agreement, so data they protect can be recorded now and decrypted "
            "later by a future quantum computer.",
            rec="Move the data to symmetric keys, or to an ML-KEM key (AWS KMS offers ML_KEM_512, "
            "ML_KEM_768 and ML_KEM_1024) where the workload can establish keys by encapsulation.",
        )
    ]


def scan_kms_signing_keys(region: str, kms, inventory: list[InventoryItem]) -> list[Finding]:
    gaps: list[dict] = []
    for k in _customer_keys(kms):
        spec, rid = k.get("KeySpec") or "", k["Arn"]
        if k.get("KeyState") != "Enabled" or k.get("KeyUsage") != "SIGN_VERIFY":
            continue
        if spec.startswith("ML_DSA_"):
            inventory.append(_item(CHECK_KMS_SIGNING, region, rid, spec, "ready", "ML-DSA key."))
        elif _classical(spec):
            inventory.append(
                _item(
                    CHECK_KMS_SIGNING,
                    region,
                    rid,
                    spec,
                    "signature",
                    "Classical signing key; a future quantum computer could forge signatures.",
                )
            )
            gaps.append(_evidence(k))
        else:
            inventory.append(
                _item(
                    CHECK_KMS_SIGNING,
                    region,
                    rid,
                    spec or None,
                    "inventory",
                    "Key spec not classified.",
                )
            )
    if not gaps:
        return []
    return [
        _finding(
            region,
            finding_id=f"qr-kms-classical-signing-{region}",
            rubric=SIGNATURE_KEYS,
            gaps=gaps,
            title="{n} KMS signing key(s) use RSA or elliptic-curve cryptography",
            description="{n} enabled customer KMS signing key(s) use a classical key spec, so "
            "signatures they make could be forged once a quantum computer can break the algorithm.",
            rec="Create an ML-DSA key (AWS KMS offers ML_DSA_44, ML_DSA_65 and ML_DSA_87) and "
            "move long-lived signatures to it once the verifiers accept ML-DSA.",
        )
    ]
