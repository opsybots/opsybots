# SPDX-License-Identifier: Apache-2.0
from performance_scanner.agent import EXAMPLE_NARRATIVES, SYSTEM_PROMPT
from opsybots_agents.output_contract import check_narrative


def test_every_example_narrative_satisfies_the_contract():
    # Few-shot examples dominate stated instructions. Before this test the prompt forbade
    # counts in prose while demonstrating them, which is what taught the model to count.
    assert EXAMPLE_NARRATIVES
    for example in EXAMPLE_NARRATIVES:
        repaired, violations = check_narrative(example)
        assert violations == {}, f"{example!r} violates {sorted(violations)}"
        assert repaired == example


def test_the_examples_actually_reach_the_system_prompt():
    # The list being contract-clean is worthless if it never renders. Deleting the
    # .replace("{examples}", ...) call left the whole suite green while the prompt shipped a
    # bare placeholder and no examples at all.
    assert "{examples}" not in SYSTEM_PROMPT
    for example in EXAMPLE_NARRATIVES:
        assert f'"{example}"' in SYSTEM_PROMPT


def test_the_org_context_placeholder_survives_the_examples_substitution():
    # {org_context} is substituted at call time, AFTER {examples} is substituted at import.
    assert "{org_context}" in SYSTEM_PROMPT
