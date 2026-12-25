# SPDX-License-Identifier: Apache-2.0
from quantum_scanner.agent import EXAMPLE_NARRATIVES, SYSTEM_PROMPT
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


def test_prompt_never_uses_the_forbidden_claims_except_to_forbid_them():
    lowered = SYSTEM_PROMPT.lower()
    assert "quantum-safe" in lowered  # the prohibition itself
    for ex in EXAMPLE_NARRATIVES:
        assert "quantum-safe" not in ex.lower() and "quantum-proof" not in ex.lower()
        assert not any(ch.isdigit() for ch in ex)


def test_contract_allows_one_level():
    from opsybots_agents import output_contract

    assert output_contract.MAX_DELTA["quantum-scanner"] == 1
    assert "quantum-scanner" not in output_contract.SIGNAL_BUMPS


def test_the_one_level_rule_reads_as_the_rubric_intends():
    # The prompt is the instruction the model follows; these pin the rules the golden run showed
    # were missing (a private resource raised for its data, a VPN tunnel treated as private).
    text = " ".join(SYSTEM_PROMPT.split())
    assert "at most one level, never more" in text
    assert "Do not move it again for exposure alone" in text
    assert "Never raise a private resource for its data alone" in text
    assert "When signals conflict or are absent, report the draft severity unchanged" in text
    assert "site-to-site VPN tunnel's traffic crosses the internet" in text
    assert "reachable only from inside a private network" not in text


def test_the_org_context_is_not_evidence_about_a_candidate():
    # The regulated golden run raised the CloudTrail client finding to high 2 of 3 times, though
    # the candidate shows neither where its callers run nor what their calls carry.
    text = " ".join(SYSTEM_PROMPT.split())
    assert (
        "It is not evidence that a candidate's traffic carries that data or crosses the internet, "
        "so raise only on what the candidate itself shows." in text
    )


def test_what_aws_offers_comes_only_from_the_candidate():
    # A review turned "Plan a move to an ML-DSA key spec" into "track ML-DSA
    # availability ... when it becomes generally available", though AWS KMS offers ML-DSA today.
    text = " ".join(SYSTEM_PROMPT.split())
    assert (
        "never write that AWS offers, supports, plans or will release anything the candidate does "
        "not state" in text
    )
    assert "keep any key spec, policy or version the candidate says AWS offers" in text
    assert (
        "never recast an option the candidate says AWS offers today as one to wait for or track"
        in text
    )


def test_post_quantum_is_said_only_of_what_the_candidate_calls_post_quantum():
    # A review read the API Gateway note's SecurityPolicy_TLS13_1_3_2025_09, named there for its
    # TLS 1.2 trade-off, as a policy that also offers a post-quantum key exchange. It does not.
    text = " ".join(SYSTEM_PROMPT.split())
    assert (
        "Never call a policy, key spec or setting post-quantum, or say it offers a post-quantum "
        "key exchange, unless the candidate says so." in text
    )
    assert "is not thereby post-quantum" in text


def test_the_narrative_rule_forbids_digits_and_spelled_out_counts():
    text = " ".join(SYSTEM_PROMPT.split())
    assert "no digits and no spelled-out counts" in text
    assert "1-3" not in text
