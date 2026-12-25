# SPDX-License-Identifier: Apache-2.0
def test_build_plan_lists_all_families(monkeypatch):
    from performance_scanner import runner

    class _Session:
        def client(self, name, region_name=None):
            return object()

    plan = runner._build_plan("us-east-1", _Session())
    families = {p.domain for p in plan}
    assert families == {"saturation", "scaling", "caching", "rightsizing"}
    names = {p.name for p in plan}
    # 5 saturation + 3 scaling + 1 per-region caching + 1 rightsizing + 1 global caching (us-east-1) = 11
    assert "cloudfront_absent" in names
    assert len(plan) == 11


def test_build_plan_skips_cloudfront_outside_us_east_1(monkeypatch):
    from performance_scanner import runner

    class _Session:
        def client(self, name, region_name=None):
            return object()

    plan = runner._build_plan("eu-west-1", _Session())
    names = {p.name for p in plan}
    assert "cloudfront_absent" not in names
    assert len(plan) == 10
