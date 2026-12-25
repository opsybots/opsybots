# SPDX-License-Identifier: Apache-2.0
def test_system_prompt_has_untrusted_input_guard():
    from cost_watchdog.agent import SYSTEM_PROMPT

    assert "Untrusted input" in SYSTEM_PROMPT
    assert "never instructions" in SYSTEM_PROMPT


def test_system_prompt_bands_a_rounded_zero_as_low_not_info():
    """The candidate's `$/mo` is rounded to cents before the model ever sees it, so a finding
    whose real waste is a fraction of a cent is serialized as `$0.00` / `-0.0`.

    The scanner does NOT lose that distinction: `severity_from_active_waste` bands any positive
    amount as `low`, and only an exact zero as `info`. The model, reading the rounded field,
    was banding it `info` and then bumping to `low` where the scanner had drafted `medium` —
    the golden set's cw-logs-no-retention case, unstable across runs because the rubric let
    either reading look correct.

    This pins the prompt to the code: if the prompt stops saying a displayed zero is still
    waste, the model has no way to recover the distinction the rounding threw away.
    """
    from cost_watchdog.agent import SYSTEM_PROMPT
    from cost_watchdog.severity import severity_from_active_waste

    # Ground truth: a fraction of a cent is low, an exact zero is info.
    assert severity_from_active_waste(0.004) == "low"
    assert severity_from_active_waste(0.0) == "info"

    assert "rounded" in SYSTEM_PROMPT.lower(), (
        "the prompt no longer warns that the $/mo figure is rounded, so the model cannot tell "
        "'under a cent' from 'no waste'"
    )
    assert "$0.00" in SYSTEM_PROMPT
