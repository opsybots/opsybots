# SPDX-License-Identifier: Apache-2.0
from datetime import date

from sunset_scanner import eol_tables


def test_lambda_table_shape():
    t = eol_tables.LAMBDA_RUNTIME_DEPRECATION
    assert t, "table must not be empty"
    assert "python3.7" in t and "nodejs14.x" in t  # the two examples from the roadmap
    for k, v in t.items():
        assert isinstance(k, str) and isinstance(v, date)


def test_all_date_tables_are_dates():
    for table in (
        eol_tables.LAMBDA_RUNTIME_DEPRECATION,
        eol_tables.EKS_STANDARD_SUPPORT_END,
        eol_tables.MSK_VERSION_EOL,
    ):
        assert table, "table must not be empty"
        for v in table.values():
            assert isinstance(v, date)


def test_prev_gen_families_is_frozenset_of_str():
    fams = eol_tables.PREV_GEN_EC2_FAMILIES
    assert isinstance(fams, frozenset) and fams
    assert all(isinstance(f, str) for f in fams)
    assert "t1" in fams and "m3" in fams


def test_every_table_has_a_source_comment():
    # Guard against undated / unsourced rot: the module text must cite a source per table.
    import inspect

    src = inspect.getsource(eol_tables)
    assert src.count("# Source:") >= 4  # lambda, eks, msk, prev-gen (+ opensearch note)


def test_opensearch_status_none_for_current():
    assert eol_tables.opensearch_status("OpenSearch_2.19") is None


def test_opensearch_status_none_for_garbage():
    assert eol_tables.opensearch_status("OpenSearch_weird") is None


def test_elasticsearch_versions_still_in_standard_support_are_not_flagged():
    """REWRITTEN. This used to assert Elasticsearch_7.10 is flagged, which codified the bug:
    the rule flagged every Elasticsearch_* domain unconditionally, but AWS gives 6.8, 7.9 and
    7.10 standard support until 2027-11-07. A customer who deliberately stayed on one of the
    three specifically-extended legacy versions got an unwarranted past-end-of-support
    finding."""
    for version in ("Elasticsearch_6.8", "Elasticsearch_7.9", "Elasticsearch_7.10"):
        assert eol_tables.opensearch_status(version, now=date(2026, 9, 11)) is None, version


def test_elasticsearch_versions_past_standard_support_are_flagged():
    for version in ("Elasticsearch_5.6", "Elasticsearch_7.1"):
        status = eol_tables.opensearch_status(version, now=date(2026, 9, 11))
        assert status is not None, version
        assert status[0] is True


def test_elasticsearch_still_flagged_once_its_date_passes():
    """The three extended versions are not exempt forever, only until 2027-11-07."""
    status = eol_tables.opensearch_status("Elasticsearch_7.10", now=date(2027, 12, 1))
    assert status is not None and status[0] is True


def test_opensearch_2_3_through_2_9_are_flagged():
    """Past standard support since 2025-11-07 and invisible under the old (1, 3) floor, which
    read everything at or above 1.3 as current."""
    for minor in range(3, 10):
        status = eol_tables.opensearch_status(f"OpenSearch_2.{minor}", now=date(2026, 9, 11))
        assert status is not None, minor
        assert status[0] is True


def test_opensearch_below_the_floor_is_still_flagged():
    """The floor is kept alongside the date table: AWS publishes dates for the versions still
    in or near support, and everything older is uniformly past it."""
    assert eol_tables.opensearch_status("OpenSearch_1.0", now=date(2026, 9, 11)) is not None


def test_a_current_opensearch_version_is_still_silent():
    assert eol_tables.opensearch_status("OpenSearch_2.19", now=date(2026, 9, 11)) is None


def test_opensearch_support_end_reports_the_date_for_the_finding():
    assert eol_tables.opensearch_support_end("OpenSearch_2.5") == date(2025, 11, 7)
    assert eol_tables.opensearch_support_end("Elasticsearch_7.10") == date(2027, 11, 7)
    assert eol_tables.opensearch_support_end("OpenSearch_2.19") is None


def test_lambda_table_holds_the_runtimes_deprecated_before_today():
    """Six already-deprecated runtimes were missing entirely, so they produced no finding at
    all. nodejs20.x, ruby3.2 and provided.al2 in particular are Amazon-Linux-2-era runtimes
    still in wide use."""
    t = eol_tables.LAMBDA_RUNTIME_DEPRECATION
    for runtime in (
        "nodejs20.x",
        "ruby3.2",
        "provided.al2",
        "dotnetcore2.1",
        "ruby2.5",
        "python2.7",
    ):
        assert runtime in t, runtime


def test_lambda_table_holds_the_runtimes_inside_the_180_day_window():
    """The check pre-flags a runtime 180 days out, which it cannot do for one it has never
    heard of."""
    t = eol_tables.LAMBDA_RUNTIME_DEPRECATION
    assert t["python3.10"] == date(2026, 10, 31)
    assert t["dotnet8"] == date(2026, 11, 10)


def test_msk_table_holds_the_versions_at_or_past_eol_today():
    """3.4.0, 3.5.1, 3.6.0 and 3.7.x are all at or past their end-of-support date as of
    2026-09-11 and produced no finding, because table.get(version) missed every one."""
    t = eol_tables.MSK_VERSION_EOL
    assert t["3.4.0"] == date(2025, 8, 4)
    assert t["3.5.1"] == date(2025, 10, 23)
    assert t["3.6.0"] == date(2026, 6, 1)
    assert t["3.7.x"] == date(2026, 9, 1)


def test_msk_table_corrects_the_four_dates_that_were_three_days_early():
    t = eol_tables.MSK_VERSION_EOL
    for version in ("2.2.1", "2.3.1", "2.4.1.1", "2.5.1"):
        assert t[version] == date(2024, 6, 8), version


def test_msk_table_holds_the_2024_09_11_cohort():
    t = eol_tables.MSK_VERSION_EOL
    for version in (
        "2.6.1",
        "2.6.2",
        "2.6.3",
        "2.7.0",
        "2.7.1",
        "2.7.2",
        "2.8.0",
        "2.8.1",
        "3.1.1",
        "3.2.0",
        "3.3.1",
        "3.3.2",
    ):
        assert t[version] == date(2024, 9, 11), version


def test_prev_gen_families_no_longer_holds_d2():
    """D2 is listed as CURRENT generation on AWS's storage-optimized page, so flagging it
    recommended modernizing off a family that is already current."""
    assert "d2" not in eol_tables.PREV_GEN_EC2_FAMILIES


def test_prev_gen_families_holds_the_six_that_were_missing():
    fams = eol_tables.PREV_GEN_EC2_FAMILIES
    for family in ("a1", "c4", "r4", "g3", "p3", "p3dn"):
        assert family in fams, family


def test_eks_standard_support_table_holds_true_standard_dates():
    """The table held end-of-EXTENDED-support dates under a standard-support key, so every EKS
    finding printed a date a year later than the truth. AWS's own FAQ worked example: standard
    support for 1.23 ended 2023-10-11 and extended support ran to 2024-10-11."""
    t = eol_tables.EKS_STANDARD_SUPPORT_END
    assert t["1.23"] == date(2023, 10, 11)
    assert t["1.31"] == date(2025, 11, 26)


def test_eks_table_holds_the_versions_already_in_extended_support_today():
    """1.32 and 1.33 are both past standard support as of 2026-09-11, so they are billing
    extended-support rates now and produced no finding at all."""
    t = eol_tables.EKS_STANDARD_SUPPORT_END
    assert t["1.32"] == date(2026, 3, 23)
    assert t["1.33"] == date(2026, 7, 29)


def test_eks_extended_support_table_is_twelve_months_after_standard():
    """The extended table is what the finding is now GRADED on, so the relationship between
    the two is load-bearing rather than decorative."""
    standard = eol_tables.EKS_STANDARD_SUPPORT_END
    extended = eol_tables.EKS_EXTENDED_SUPPORT_END
    assert set(standard) == set(extended)
    for version, std in standard.items():
        ext = extended[version]
        assert ext > std, version
        # Twelve months, allowing for the day-of-month arithmetic AWS publishes.
        assert 364 <= (ext - std).days <= 367, version
