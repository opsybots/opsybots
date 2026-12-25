# SPDX-License-Identifier: Apache-2.0
import re

import pytest
from botocore.exceptions import ClientError

from commitment_scanner.scanners.coverage import (
    scan_database_coverage,
    scan_savings_plans_coverage,
)


class _RdsRecommendationPaginator:
    """Serves get_reservation_purchase_recommendation as pages, keyed by TermInYears.

    `rds` maps TermInYears to a single RecommendationSummary dict, served back as one
    page (one Recommendation). `rds_pages` maps TermInYears to a LIST OF PAGES, each
    page being the list of RecommendationSummary dicts that page carries, so a test can
    put an EMPTY page first and prove the scanner keeps reading past it.
    """

    def __init__(self, rds, rds_pages):
        self._rds = rds
        self._rds_pages = rds_pages

    def paginate(self, **kw):
        term = kw["TermInYears"]
        if term in self._rds_pages:
            return iter(
                {"Recommendations": [{"RecommendationSummary": s} for s in page]}
                for page in self._rds_pages[term]
            )
        summary = self._rds.get(term, {})
        recs = [{"RecommendationSummary": summary}] if summary else []
        return iter([{"Recommendations": recs}])


class _StubCE:
    """Returns canned purchase-recommendation summaries keyed by (type, term)."""

    def __init__(self, sp=None, rds=None, rds_pages=None):
        self._sp = sp or {}
        self._rds = rds or {}
        self._rds_pages = rds_pages or {}

    def get_savings_plans_purchase_recommendation(self, **kw):
        summary = self._sp.get((kw["SavingsPlansType"], kw["TermInYears"]), {})
        return {
            "SavingsPlansPurchaseRecommendation": {
                "SavingsPlansPurchaseRecommendationSummary": summary
            }
        }

    def get_paginator(self, name):
        assert name == "get_reservation_purchase_recommendation"
        return _RdsRecommendationPaginator(self._rds, self._rds_pages)


def test_sp_coverage_emits_when_savings_clear_floor_and_carries_range():
    ce = _StubCE(
        sp={
            ("COMPUTE_SP", "ONE_YEAR"): {
                "EstimatedMonthlySavingsAmount": "150.0",
                "HourlyCommitmentToPurchase": "1.25",
                "CurrentOnDemandSpend": "900.0",
            },
            ("COMPUTE_SP", "THREE_YEARS"): {"EstimatedMonthlySavingsAmount": "280.0"},
            ("EC2_INSTANCE_SP", "ONE_YEAR"): {"EstimatedMonthlySavingsAmount": "2.0"},
            ("EC2_INSTANCE_SP", "THREE_YEARS"): {"EstimatedMonthlySavingsAmount": "3.0"},
        }
    )
    findings = scan_savings_plans_coverage(ce)
    # COMPUTE_SP clears the floor; EC2_INSTANCE_SP ($2/mo) does not.
    assert [f.finding_id for f in findings] == ["commitment-coverage-compute-sp"]
    f = findings[0]
    assert f.severity == "high"  # 150/mo
    assert f.recommendation.estimated_impact_usd_monthly == 150.0
    assert f.metadata["three_year_monthly_savings_usd"] == 280.0


def test_rds_ri_coverage_empty_when_no_recommendation():
    assert scan_database_coverage(_StubCE(rds={})) == []


def test_rds_ri_coverage_emits_with_range():
    ce = _StubCE(
        rds={
            "ONE_YEAR": {"TotalEstimatedMonthlySavingsAmount": "60.0"},
            "THREE_YEARS": {"TotalEstimatedMonthlySavingsAmount": "110.0"},
        }
    )
    findings = scan_database_coverage(ce)
    assert [f.finding_id for f in findings] == ["commitment-coverage-database"]
    assert findings[0].severity == "medium"  # 60/mo
    assert findings[0].metadata["three_year_monthly_savings_usd"] == 110.0


def test_rds_ri_coverage_reads_a_recommendation_that_lands_on_page_two():
    # Page one carries no recommendations at all, so a single-shot call, or a paginator read
    # that stops after page one, sees nothing and emits no finding. The dollars asserted are
    # page two's own AWS-issued summary.
    ce = _StubCE(
        rds_pages={
            "ONE_YEAR": [[], [{"TotalEstimatedMonthlySavingsAmount": "40.0"}]],
            "THREE_YEARS": [[], [{"TotalEstimatedMonthlySavingsAmount": "70.0"}]],
        }
    )
    findings = scan_database_coverage(ce)
    assert [f.finding_id for f in findings] == ["commitment-coverage-database"]
    assert findings[0].recommendation.estimated_impact_usd_monthly == 40.0
    assert findings[0].metadata["three_year_monthly_savings_usd"] == 70.0


def test_rds_ri_coverage_reports_one_summary_and_never_a_cross_page_total():
    # Pins the deliberate first-recommendation semantics of _rds_summary. Cost Explorer
    # documents RecommendationSummary as a summary of the whole recommendation while
    # NextPageToken walks the detail rows inside it, so summing the per-page summaries would
    # report 2x here purely because the result spanned two pages. The finding must carry one
    # AWS-issued summary, and its evidence must be that same untouched record.
    ce = _StubCE(
        rds_pages={
            "ONE_YEAR": [
                [{"TotalEstimatedMonthlySavingsAmount": "40.0", "CurrencyCode": "USD"}],
                [{"TotalEstimatedMonthlySavingsAmount": "20.0", "CurrencyCode": "USD"}],
            ],
            "THREE_YEARS": [
                [{"TotalEstimatedMonthlySavingsAmount": "70.0", "CurrencyCode": "USD"}],
                [{"TotalEstimatedMonthlySavingsAmount": "30.0", "CurrencyCode": "USD"}],
            ],
        }
    )
    findings = scan_database_coverage(ce)
    assert findings[0].recommendation.estimated_impact_usd_monthly == 40.0
    assert findings[0].metadata["three_year_monthly_savings_usd"] == 70.0
    assert findings[0].evidence.raw["rds_ri"]["one_year_no_upfront"] == {
        "TotalEstimatedMonthlySavingsAmount": "40.0",
        "CurrencyCode": "USD",
    }


def _client_error(code, op):
    return ClientError({"Error": {"Code": code, "Message": "x"}}, op)


class _RaisingRdsPaginator:
    """get_paginator() itself must never raise; the error only surfaces once the
    caller starts iterating the pages, matching how botocore paginators behave."""

    def __init__(self, code):
        self._code = code

    def paginate(self, **kw):
        def _pages():
            raise _client_error(self._code, "GetReservationPurchaseRecommendation")
            yield  # pragma: no cover - unreachable, keeps this a generator function

        return _pages()


class _RaisingCE:
    def __init__(self, code):
        self._code = code

    def get_savings_plans_purchase_recommendation(self, **kw):
        raise _client_error(self._code, "GetSavingsPlansPurchaseRecommendation")

    def get_paginator(self, name):
        assert name == "get_reservation_purchase_recommendation"
        return _RaisingRdsPaginator(self._code)


def test_coverage_empty_on_data_unavailable():
    ce = _RaisingCE("DataUnavailableException")
    assert scan_savings_plans_coverage(ce) == []
    assert scan_database_coverage(ce) == []


def test_coverage_reraises_other_client_errors():
    ce = _RaisingCE("AccessDeniedException")
    with pytest.raises(ClientError):
        scan_savings_plans_coverage(ce)
    with pytest.raises(ClientError):
        scan_database_coverage(ce)


# --- #295: what a paginated RDS recommendation response actually means -------------------------
#
# The open question was whether Cost Explorer repeats one RecommendationSummary across pages,
# which would make summing report a multiple of the real savings. It does not, and the reason is
# now recorded in _rds_summary rather than left as a comment saying it needs checking:
#
#   - botocore's service model, generated from AWS's own API definition, documents PageSize as
#     "the number of RECOMMENDATIONS returned in a single response object", and each
#     RecommendationSummary as a summary of "this recommendation". So pagination walks the
#     Recommendations LIST and distinct recommendations never share a summary.
#   - A ReservationPurchaseRecommendation echoes AccountScope, LookbackPeriodInDays, TermInYears,
#     PaymentOption and ServiceSpecification, all of which the call pins, so only one combination
#     can come back.
#   - Measured on two live accounts, 30 queries over 7 services and all 3 account scopes with
#     PageSize=1: every response held 0 or 1 recommendation, and none returned a NextPageToken.
#
# These pin the resulting behaviour. Note what they deliberately do NOT do: assert that summing
# is wrong. No mock can settle that, which is exactly why the question needed live observation.


class _MultiRecPaginator:
    """Serves get_reservation_purchase_recommendation as caller-specified pages of whole
    Recommendations, so a test can put several on one page or spread them across pages."""

    def __init__(self, pages_by_term):
        self._pages_by_term = pages_by_term

    def paginate(self, **kw):
        pages = self._pages_by_term.get(kw["TermInYears"], [[]])
        return iter([{"Recommendations": p} for p in pages])


class _MultiRecCE:
    def __init__(self, pages_by_term):
        self._pages_by_term = pages_by_term

    def get_paginator(self, name):
        assert name == "get_reservation_purchase_recommendation"
        return _MultiRecPaginator(self._pages_by_term)

    def get_savings_plans_purchase_recommendation(self, **kw):
        return {
            "SavingsPlansPurchaseRecommendation": {"SavingsPlansPurchaseRecommendationSummary": {}}
        }


def _rec(savings):
    return {"RecommendationSummary": {"TotalEstimatedMonthlySavingsAmount": savings}}


def test_rds_coverage_reads_a_recommendation_that_lands_on_page_two():
    """Page one carrying no recommendations is the reason the paginator is there at all, and it
    is the one multi-page shape that has to keep working."""
    ce = _MultiRecCE(
        {
            "ONE_YEAR": [[], [_rec("400.0")]],
            "THREE_YEARS": [[], [_rec("900.0")]],
        }
    )

    findings = scan_database_coverage(ce)

    assert len(findings) == 1
    assert findings[0].recommendation.estimated_impact_usd_monthly == 400.0
    assert "$900/mo" in findings[0].title


def test_rds_coverage_uses_the_first_recommendation_and_records_how_many_there_were():
    """If CE ever returns a shape neither its model nor 30 live queries produced, the extra
    recommendations must not be silently discarded with no trace. The dollar figure stays on the
    safe side (under-report rather than inflate) and the count reaches the evidence."""
    ce = _MultiRecCE(
        {
            "ONE_YEAR": [[_rec("400.0"), _rec("50.0")], [_rec("25.0")]],
            "THREE_YEARS": [[_rec("900.0")]],
        }
    )

    findings = scan_database_coverage(ce)

    assert findings[0].recommendation.estimated_impact_usd_monthly == 400.0
    assert findings[0].evidence.raw["rds_ri"]["recommendation_counts"] == {
        "one_year": 3,
        "three_year": 1,
    }


def test_rds_coverage_records_the_expected_single_recommendation_count():
    ce = _MultiRecCE({"ONE_YEAR": [[_rec("400.0")]], "THREE_YEARS": [[_rec("900.0")]]})

    findings = scan_database_coverage(ce)

    assert findings[0].evidence.raw["rds_ri"]["recommendation_counts"] == {
        "one_year": 1,
        "three_year": 1,
    }


class _RecordingCE(_StubCE):
    """Records every Savings Plans recommendation request so a test can assert on the terms."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.sp_calls = []

    def get_savings_plans_purchase_recommendation(self, **kw):
        self.sp_calls.append((kw["SavingsPlansType"], kw["TermInYears"], kw["PaymentOption"]))
        return super().get_savings_plans_purchase_recommendation(**kw)


_RI_60 = {
    "ONE_YEAR": {"TotalEstimatedMonthlySavingsAmount": "60.0"},
    "THREE_YEARS": {"TotalEstimatedMonthlySavingsAmount": "110.0"},
}


def _dbsp(monthly, hourly="0.40"):
    return {
        ("DATABASE_SP", "ONE_YEAR"): {
            "EstimatedMonthlySavingsAmount": monthly,
            "HourlyCommitmentToPurchase": hourly,
        }
    }


def test_database_coverage_counts_the_larger_one_year_saving_once():
    # An RI and a Database plan cannot cover the same workload, so 60 + 90 would count the
    # same database spend twice. Only the larger 1-year figure is counted.
    (f,) = scan_database_coverage(_StubCE(rds=_RI_60, sp=_dbsp("90.0")))
    assert f.recommendation.estimated_impact_usd_monthly == 90.0
    assert f.metadata["counted_option"] == "database_sp"
    assert f.metadata["rds_ri_one_year_monthly_savings_usd"] == 60.0
    assert f.metadata["database_sp_monthly_savings_usd"] == 90.0
    assert "$110/mo" in f.title
    assert "cannot cover the same workload" in f.description
    assert "does not break it down by service" in f.description
    assert f.resource.ids == ["Amazon Relational Database Service", "DATABASE_SP"]


def test_database_coverage_prefers_the_ri_figure_when_it_is_larger():
    rds = {
        "ONE_YEAR": {"TotalEstimatedMonthlySavingsAmount": "120.0"},
        "THREE_YEARS": {"TotalEstimatedMonthlySavingsAmount": "200.0"},
    }
    (f,) = scan_database_coverage(_StubCE(rds=rds, sp=_dbsp("50.0")))
    assert f.recommendation.estimated_impact_usd_monthly == 120.0
    assert f.metadata["counted_option"] == "rds_ri"
    assert "$200/mo" in f.title


def test_database_coverage_database_plan_only():
    (f,) = scan_database_coverage(_StubCE(rds={}, sp=_dbsp("45.0", hourly="0.20")))
    assert f.recommendation.estimated_impact_usd_monthly == 45.0
    assert f.resource.ids == ["DATABASE_SP"]
    assert f.metadata["three_year_monthly_savings_usd"] is None
    assert "$0.20/hr" in f.recommendation.summary
    assert "Reserved" not in f.recommendation.summary


def test_database_coverage_title_ceiling_never_undercuts_the_counted_floor():
    # A 1-year RI recommendation clears the floor, but the 3-year all-upfront term comes back
    # empty (the same shape Cost Explorer's DataUnavailableException produces, see
    # is_data_unavailable), and no Database Savings Plan clears the floor either. `up_to` used to
    # be computed from ri_3yr and sp_counted alone, so this exact shape rendered "save up to
    # $0/mo" in the title while the finding's own impact_usd_monthly was $60/mo.
    rds = {"ONE_YEAR": {"TotalEstimatedMonthlySavingsAmount": "60.0"}}
    (f,) = scan_database_coverage(_StubCE(rds=rds))
    counted = f.recommendation.estimated_impact_usd_monthly
    assert counted == 60.0
    title_amount = float(re.search(r"\$([\d,]+)/mo", f.title).group(1).replace(",", ""))
    assert title_amount >= counted
    assert "$60/mo" in f.title


def test_database_coverage_empty_when_neither_clears_the_floor():
    rds = {"ONE_YEAR": {"TotalEstimatedMonthlySavingsAmount": "5.0"}}
    assert scan_database_coverage(_StubCE(rds=rds, sp=_dbsp("4.0"))) == []


def test_database_coverage_requests_the_only_database_plan_term_sold():
    # Database Savings Plans are sold on ONE term: 1 year, no upfront. Asking for a 3-year
    # or upfront figure prices a product that does not exist.
    ce = _RecordingCE(rds=_RI_60, sp=_dbsp("90.0"))
    scan_database_coverage(ce)
    db_calls = [c for c in ce.sp_calls if c[0] == "DATABASE_SP"]
    assert db_calls == [("DATABASE_SP", "ONE_YEAR", "NO_UPFRONT")]


def test_database_coverage_never_claims_rds_cannot_use_savings_plans():
    (f,) = scan_database_coverage(_StubCE(rds=_RI_60, sp=_dbsp("90.0")))
    assert "cannot use Savings Plans" not in f.description
