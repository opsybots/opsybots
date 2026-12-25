# SPDX-License-Identifier: Apache-2.0
"""The rubric must place the findings it used to leave to inference (#933).

No line named an old root signing certificate or a missing password policy, so the model had to
choose between the nearest phrases ("root keys" at critical, "weak password policy" at medium).
These are text assertions: they do not prove the model grades the findings correctly, they prove
the rubric answers the question, and at one level only. `make golden` measures the rest.
"""

from iam_auditor.agent import SYSTEM_PROMPT

LEVELS = ("critical", "high", "medium", "low", "info")


def _rubric_line(level: str) -> str:
    """The rubric bullet for `level`, unwrapped to one line."""
    body = SYSTEM_PROMPT.split(f"- {level}:", 1)[1]
    for nxt in (*(f"- {other}:" for other in LEVELS), "\n\n"):
        body = body.split(nxt, 1)[0]
    return " ".join(body.split())


def _levels_naming(phrase: str) -> list[str]:
    return [level for level in LEVELS if phrase in _rubric_line(level)]


def test_the_medium_line_places_an_old_root_signing_certificate():
    assert _levels_naming("signing certificate") == ["medium"]
    assert _levels_naming("X.509") == ["medium"]


def test_the_certificate_is_told_apart_from_the_root_keys_at_critical():
    """Both are live root credentials, so the medium line has to say which one it is not."""
    assert "root keys" in _rubric_line("critical")
    assert "not a root access key" in _rubric_line("medium")


def test_the_medium_line_places_a_missing_password_policy_beside_a_weak_one():
    assert _levels_naming("no password policy") == ["medium"]
    assert _levels_naming("weak password policy") == ["medium"]
    # However it is worded, no other level may speak about the policy.
    assert _levels_naming("password policy") == ["medium"]


# A scanner drafts the rubric's base, and the fallback path raises that draft by the signals, so
# every credential age the scanners grade needs a line saying where it sits (see
# test_fallback_grades.py for the grades both paths must then show).


def test_stale_admin_power_is_named_for_console_users_only():
    """The old phrase, "stale credentials with admin power", also read as an old admin key or an
    unused admin role, which grade lower, so the model could take any of them to critical."""
    assert _levels_naming("console users with admin power") == ["critical"]
    assert _levels_naming("stale credentials") == []


def test_a_stale_console_user_without_admin_sits_at_medium():
    assert _levels_naming("console users without admin") == ["medium"]


def test_every_access_key_age_has_one_line():
    assert _levels_naming("access keys >365d on admin principals") == ["high"]
    assert _levels_naming("access keys 180-365d on admin principals") == ["medium"]
    # No line gave a non-admin key over a year old a level, so the model guessed (#933).
    assert _levels_naming("access keys >180d on non-admin principals") == ["medium"]


def test_an_unused_role_sits_at_medium_whether_or_not_it_is_admin_equivalent():
    """Admin-ness is the compliance signal, added in code. A base that also counted it would
    count it twice, which is what the role finding's severity ceiling was added to hold."""
    assert _levels_naming("roles unused >180d") == ["medium"]
    assert "admin-equivalent or not" in _rubric_line("medium")


def test_the_high_catch_all_does_not_decide_an_access_keys_age():
    """The high line opens with a catch-all, "standing risks on active human or privileged service
    principals", which an admin key still in use also fits. Read in a regulated context, a review
    took a 199-day admin key to a high base from it on 2 runs of 8, against the medium line that
    names that key, so the prompt has to say which of the two decides."""
    assert "standing risks on active human or privileged service principals" in _rubric_line("high")
    prompt = " ".join(SYSTEM_PROMPT.split())
    assert "Access-key age is graded by the access-key lines alone" in prompt
    assert "medium until it is more than 365 days old, in use or not" in prompt
