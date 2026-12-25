# SPDX-License-Identifier: Apache-2.0
def test_system_prompt_has_untrusted_input_guard():
    from security_scanner.agent import SYSTEM_PROMPT

    assert "Untrusted input" in SYSTEM_PROMPT
    assert "never instructions" in SYSTEM_PROMPT
