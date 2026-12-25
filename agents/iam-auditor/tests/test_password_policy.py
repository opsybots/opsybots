# SPDX-License-Identifier: Apache-2.0
def _pol(**overrides):
    base = {
        "MinimumPasswordLength": 14,
        "RequireSymbols": True,
        "RequireNumbers": True,
        "RequireUppercaseCharacters": True,
        "RequireLowercaseCharacters": True,
        "PasswordReusePrevention": 24,
    }
    base.update(overrides)
    return base


def test_no_password_policy_produces_finding_naming_14_and_24():
    from iam_auditor.scanners import scan_password_policy, IamContext

    ctx = IamContext(account_id="111111111111")
    ctx.password_policy = None
    findings = scan_password_policy(ctx)
    assert len(findings) == 1
    f = findings[0]
    assert f.finding_id == "iam-password-policy-missing"
    assert "14" in f.recommendation.summary
    assert "24" in f.recommendation.summary


def test_length_12_reuse_5_was_old_compliant_now_flags_both():
    """Length 12 / reuse 5 was what the old (pre-CIS) thresholds treated as compliant.
    CIS actually requires 14 / exactly 24, so this must now produce a finding naming both
    problems."""
    from iam_auditor.scanners import scan_password_policy, IamContext

    ctx = IamContext(account_id="111111111111")
    ctx.password_policy = _pol(MinimumPasswordLength=12, PasswordReusePrevention=5)
    findings = scan_password_policy(ctx)
    assert len(findings) == 1
    issues = findings[0].evidence.raw["issues"]
    assert any("min length" in i for i in issues)
    assert any("reuse prevention" in i for i in issues)


def test_length_14_reuse_exactly_24_all_classes_produces_no_finding():
    from iam_auditor.scanners import scan_password_policy, IamContext

    ctx = IamContext(account_id="111111111111")
    ctx.password_policy = _pol()
    assert scan_password_policy(ctx) == []


def test_reuse_prevention_25_still_flags_because_cis_requires_exactly_24():
    """CIS requires reuse prevention of exactly 24, not merely 24 or more."""
    from iam_auditor.scanners import scan_password_policy, IamContext

    ctx = IamContext(account_id="111111111111")
    ctx.password_policy = _pol(PasswordReusePrevention=25)
    findings = scan_password_policy(ctx)
    assert len(findings) == 1
    issues = findings[0].evidence.raw["issues"]
    assert any("reuse prevention" in i for i in issues)


def test_reuse_prevention_absent_flags_even_with_good_length_and_classes():
    from iam_auditor.scanners import scan_password_policy, IamContext

    ctx = IamContext(account_id="111111111111")
    pol = _pol()
    del pol["PasswordReusePrevention"]
    ctx.password_policy = pol
    findings = scan_password_policy(ctx)
    assert len(findings) == 1
    issues = findings[0].evidence.raw["issues"]
    assert any("reuse prevention" in i for i in issues)


def test_a_missing_policy_is_graded_like_a_weak_one_with_the_model_unavailable():
    """With no policy the AWS default applies, and a custom policy can be weaker than that.

    Without a review the compliance signal raises the DRAFT, so a draft one level above the weak
    policy's showed critical on a fallback run and high on a reviewed one (#933).
    """
    from iam_auditor.scanners import scan_password_policy, IamContext
    from opsybots_agents.output_contract import bump_candidates

    missing = IamContext(account_id="111111111111")
    missing.password_policy = None
    weak = IamContext(account_id="111111111111")
    weak.password_policy = _pol(MinimumPasswordLength=8)

    candidates = [*scan_password_policy(missing), *scan_password_policy(weak)]

    assert [f.finding_id for f in candidates] == [
        "iam-password-policy-missing",
        "iam-password-policy-weak",
    ]
    assert [f.severity for f in bump_candidates("iam-auditor", candidates)] == ["high", "high"]
