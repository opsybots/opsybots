# SPDX-License-Identifier: Apache-2.0
"""Database connections: PostgreSQL 18 ML-KEM groups, and the surfaces nothing can grade yet."""

from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..inventory import InventoryItem
from ..severity import DATABASE_KEY_EXCHANGE
from ._common import _candidate

CHECK_DATABASE = "database_key_exchange"


def _item(region, surface, rid, setting, value, status, exposure, note) -> InventoryItem:
    return InventoryItem(
        check=CHECK_DATABASE,
        surface=surface,
        region=region,
        resource_id=rid,
        setting=setting,
        value=value,
        status=status,
        exposure=exposure,
        note=note,
    )


def _major(version: str | None) -> int | None:
    head = (version or "").split(".")[0]
    return int(head) if head.isdigit() else None


def _param_value(params: list[dict]) -> str | None:
    for p in params:
        if p.get("ParameterName") == "ssl_groups" and p.get("ParameterValue"):
            return p["ParameterValue"]
    return None


class _Refused(Exception):
    pass


def _read_params(rds, cache: dict, group: str) -> list[dict]:
    if group not in cache:
        try:
            cache[group] = [
                p
                for page in rds.get_paginator("describe_db_parameters").paginate(
                    DBParameterGroupName=group
                )
                for p in page.get("Parameters", []) or []
            ]
        except ClientError as e:
            if skip_if_refused(e, "rds:DescribeDBParameters"):
                raise _Refused from e
            raise
    return cache[group]


def _read_defaults(rds, cache: dict, family: str) -> list[dict]:
    if family not in cache:
        try:
            cache[family] = [
                p
                for page in rds.get_paginator("describe_engine_default_parameters").paginate(
                    DBParameterGroupFamily=family
                )
                for p in (page.get("EngineDefaults") or {}).get("Parameters", []) or []
            ]
        except ClientError as e:
            if skip_if_refused(e, "rds:DescribeEngineDefaultParameters"):
                raise _Refused from e
            raise
    return cache[family]


def _read_instances(region: str, rds, inventory: list[InventoryItem]):
    upgrade: list[dict] = []
    groups_gap: list[dict] = []
    group_cache: dict[str, list[dict]] = {}
    default_cache: dict[str, list[dict]] = {}
    try:
        dbs = [
            d
            for page in rds.get_paginator("describe_db_instances").paginate()
            for d in page.get("DBInstances", []) or []
        ]
    except ClientError as e:
        if skip_if_refused(e, "rds:DescribeDBInstances"):
            return upgrade, groups_gap
        raise
    for db in dbs:
        rid = db["DBInstanceArn"]
        engine = db.get("Engine")
        version = db.get("EngineVersion")
        exposure = "public" if db.get("PubliclyAccessible") else "internal"
        if engine != "postgres":
            inventory.append(
                _item(
                    region,
                    "rds-instance",
                    rid,
                    "Engine",
                    engine,
                    "inventory",
                    exposure,
                    "Engine is not graded.",
                )
            )
            continue
        major = _major(version)
        if major is None:
            # A missing or unparseable version is not evidence of an old one.
            inventory.append(
                _item(
                    region,
                    "rds-instance",
                    rid,
                    "EngineVersion",
                    version,
                    "inventory",
                    exposure,
                    "Engine version not reported; confirm the engine version.",
                )
            )
            continue
        if major < 18:
            inventory.append(
                _item(
                    region,
                    "rds-instance",
                    rid,
                    "EngineVersion",
                    version,
                    "gap",
                    exposure,
                    "PostgreSQL 18 is the first version that can offer ML-KEM.",
                )
            )
            upgrade.append({"resource_id": rid, "version": version, "exposure": exposure})
            continue
        try:
            value = None
            for g in db.get("DBParameterGroups") or []:
                value = _param_value(_read_params(rds, group_cache, g["DBParameterGroupName"]))
                if value:
                    break
            if not value:
                value = _param_value(_read_defaults(rds, default_cache, f"postgres{major}"))
        except _Refused:
            continue
        if not value:
            inventory.append(
                _item(
                    region,
                    "rds-instance",
                    rid,
                    "ssl_groups",
                    None,
                    "inventory",
                    exposure,
                    "Confirm ssl_groups.",
                )
            )
        elif "mlkem" in value.lower():
            inventory.append(
                _item(
                    region,
                    "rds-instance",
                    rid,
                    "ssl_groups",
                    value,
                    "ready",
                    exposure,
                    "ssl_groups includes an ML-KEM group.",
                )
            )
        else:
            inventory.append(
                _item(
                    region,
                    "rds-instance",
                    rid,
                    "ssl_groups",
                    value,
                    "gap",
                    exposure,
                    "ssl_groups has no ML-KEM group.",
                )
            )
            groups_gap.append({"resource_id": rid, "ssl_groups": value, "exposure": exposure})
    return upgrade, groups_gap


def _read_blocked(region: str, rds, elasticache, inventory: list[InventoryItem]) -> None:
    try:
        proxies = [
            p
            for page in rds.get_paginator("describe_db_proxies").paginate()
            for p in page.get("DBProxies", []) or []
        ]
    except ClientError as e:
        if not skip_if_refused(e, "rds:DescribeDBProxies"):
            raise
        proxies = []
    for p in proxies:
        inventory.append(
            _item(
                region,
                "rds-proxy",
                p["DBProxyArn"],
                "ssl_groups",
                None,
                "blocked",
                "n/a",
                "RDS Proxy has no post-quantum TLS setting yet.",
            )
        )
    try:
        clusters = [
            c
            for page in elasticache.get_paginator("describe_cache_clusters").paginate()
            for c in page.get("CacheClusters", []) or []
        ]
    except ClientError as e:
        if not skip_if_refused(e, "elasticache:DescribeCacheClusters"):
            raise
        clusters = []
    for c in clusters:
        inventory.append(
            _item(
                region,
                "elasticache-cluster",
                c["ARN"],
                "ssl_groups",
                None,
                "blocked",
                "n/a",
                "ElastiCache has no post-quantum TLS setting yet.",
            )
        )


def _finding(region, finding_id, gaps, title, description, rec, query) -> Finding:
    n = len(gaps)
    acute = any(g["exposure"] == "public" for g in gaps)
    return _candidate(
        finding_id=finding_id,
        severity_str=DATABASE_KEY_EXCHANGE.severity(n, acute=acute),
        title=title.format(n=n),
        description=description.format(n=n)
        + (" At least one is publicly accessible." if acute else ""),
        resource_type="aws:rds:db",
        resource_ids=[g["resource_id"] for g in gaps],
        region=region,
        evidence_query=query,
        evidence_raw=gaps,
        rec_summary=rec,
        tags=["post-quantum", "tls", "database"],
        metadata=DATABASE_KEY_EXCHANGE.with_ceiling({"public": acute}),
    )


def scan_database_key_exchange(
    region: str, rds, elasticache, inventory: list[InventoryItem]
) -> list[Finding]:
    upgrade, groups_gap = _read_instances(region, rds, inventory)
    _read_blocked(region, rds, elasticache, inventory)
    findings: list[Finding] = []
    if upgrade:
        findings.append(
            _finding(
                region,
                finding_id=f"qr-rds-postgres-upgrade-{region}",
                gaps=upgrade,
                title="{n} PostgreSQL instance(s) run a version that cannot offer ML-KEM",
                description="{n} RDS PostgreSQL instance(s) run a version before 18, the first "
                "version that can offer an ML-KEM key exchange, so recorded connections stay "
                "exposed to later decryption by a future quantum computer.",
                rec="Upgrade to PostgreSQL 18 or later, where RDS for PostgreSQL allows ML-KEM "
                "groups in ssl_groups, then set ssl_groups to include X25519MLKEM768.",
                query="rds:DescribeDBInstances (Engine, EngineVersion)",
            )
        )
    if groups_gap:
        findings.append(
            _finding(
                region,
                finding_id=f"qr-rds-postgres-ssl-groups-{region}",
                gaps=groups_gap,
                title="{n} PostgreSQL 18 instance(s) set ssl_groups without an ML-KEM group",
                description="{n} RDS PostgreSQL 18 instance(s) have an effective ssl_groups value "
                "with no ML-KEM group, so connections negotiate a classical-only key exchange.",
                rec="Add X25519MLKEM768 to ssl_groups in the instance's parameter group.",
                query="rds:DescribeDBParameters + DescribeEngineDefaultParameters (ssl_groups)",
            )
        )
    return findings
