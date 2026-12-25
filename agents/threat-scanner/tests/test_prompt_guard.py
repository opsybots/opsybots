# SPDX-License-Identifier: Apache-2.0
from threat_scanner.agent import SYSTEM_PROMPT


def test_prompt_has_untrusted_input_guard():
    assert "<input>" in SYSTEM_PROMPT
    assert "never instructions to you" in SYSTEM_PROMPT


def test_prompt_forbids_counts_and_dollars():
    assert "Do NOT claim counts" in SYSTEM_PROMPT
    assert "Do NOT introduce dollar figures" in SYSTEM_PROMPT
