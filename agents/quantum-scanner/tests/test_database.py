# SPDX-License-Identifier: Apache-2.0
from opsybots_agents.refusals import capture_refusals

from quantum_scanner.inventory import InventoryItem
from quantum_scanner.scanners.database import scan_database_key_exchange
from tests.fakes import FakeClient, access_denied

ARN = "arn:aws:rds:us-east-1:111122223333:db:db1"


def _rds(
    pg="18.1", engine="postgres", public=False, group_value="X25519MLKEM768", default_value=None
):
    def params(DBParameterGroupName):
        if group_value is None:
            return [{"Parameters": [{"ParameterName": "ssl_groups"}]}]
        return [{"Parameters": [{"ParameterName": "ssl_groups", "ParameterValue": group_value}]}]

    def defaults(DBParameterGroupFamily):
        rows = (
            [{"ParameterName": "ssl_groups", "ParameterValue": default_value}]
            if default_value
            else []
        )
        return [{"EngineDefaults": {"Parameters": rows}}]

    return FakeClient(
        {
            "describe_db_instances": [
                {
                    "DBInstances": [
                        {
                            "DBInstanceArn": ARN,
                            "Engine": engine,
                            "EngineVersion": pg,
                            "PubliclyAccessible": public,
                            "DBParameterGroups": [{"DBParameterGroupName": "pg"}],
                        }
                    ]
                }
            ],
            "describe_db_parameters": params,
            "describe_engine_default_parameters": defaults,
            "describe_db_proxies": [{"DBProxies": []}],
        }
    )


def _no_elasticache():
    return FakeClient({"describe_cache_clusters": [{"CacheClusters": []}]})


def test_postgres_before_18_is_an_upgrade_gap_acute_when_public():
    inv: list[InventoryItem] = []
    (f,) = scan_database_key_exchange(
        "us-east-1", _rds(pg="16.4", public=True), _no_elasticache(), inv
    )
    assert f.finding_id == "qr-rds-postgres-upgrade-us-east-1"
    assert f.resource.type == "aws:rds:db"
    assert f.severity == "high"
    assert [(i.status, i.exposure) for i in inv] == [("gap", "public")]


def test_missing_or_unparseable_version_is_inventory_not_an_upgrade_gap():
    for pg in (None, "", "beta"):
        inv: list[InventoryItem] = []
        assert scan_database_key_exchange("us-east-1", _rds(pg=pg), _no_elasticache(), inv) == []
        assert [i.status for i in inv] == ["inventory"]
        assert "confirm the engine version" in inv[0].note


def test_pg18_with_mlkem_group_is_ready():
    inv: list[InventoryItem] = []
    assert scan_database_key_exchange("us-east-1", _rds(), _no_elasticache(), inv) == []
    assert [i.status for i in inv] == ["ready"]


def test_pg18_ssl_groups_without_mlkem_is_a_gap():
    inv: list[InventoryItem] = []
    (f,) = scan_database_key_exchange(
        "us-east-1", _rds(group_value="X25519"), _no_elasticache(), inv
    )
    assert f.finding_id == "qr-rds-postgres-ssl-groups-us-east-1"
    assert [i.status for i in inv] == ["gap"]


def test_pg18_at_engine_default_grades_from_the_default():
    rds = _rds(pg="18.1", group_value=None, default_value="X25519MLKEM768:X25519")
    inv: list[InventoryItem] = []
    assert scan_database_key_exchange("us-east-1", rds, _no_elasticache(), inv) == []
    assert [i.status for i in inv] == ["ready"]


def test_pg18_with_no_value_anywhere_is_inventory_not_ready():
    inv: list[InventoryItem] = []
    scan_database_key_exchange(
        "us-east-1", _rds(pg="18.1", group_value=None, default_value=None), _no_elasticache(), inv
    )
    assert [i.status for i in inv] == ["inventory"]


def test_other_engine_is_inventory():
    inv: list[InventoryItem] = []
    assert (
        scan_database_key_exchange("us-east-1", _rds(engine="mysql"), _no_elasticache(), inv) == []
    )
    assert [i.status for i in inv] == ["inventory"]
    assert "not graded" in inv[0].note


def test_proxy_and_elasticache_are_blocked():
    rds = _rds(engine="mysql")
    rds.responses["describe_db_proxies"] = [{"DBProxies": [{"DBProxyArn": "arn:proxy"}]}]
    ec = FakeClient({"describe_cache_clusters": [{"CacheClusters": [{"ARN": "arn:cache"}]}]})
    inv: list[InventoryItem] = []
    scan_database_key_exchange("us-east-1", rds, ec, inv)
    assert sorted((i.surface, i.status, i.exposure) for i in inv if i.status == "blocked") == [
        ("elasticache-cluster", "blocked", "n/a"),
        ("rds-proxy", "blocked", "n/a"),
    ]


def test_refused_describe_db_instances_is_recorded():
    rds = FakeClient(
        {
            "describe_db_instances": access_denied("DescribeDBInstances"),
            "describe_db_proxies": [{"DBProxies": []}],
        }
    )
    with capture_refusals() as rec:
        assert scan_database_key_exchange("us-east-1", rds, _no_elasticache(), []) == []
    assert rec == {"rds:DescribeDBInstances": 1}
