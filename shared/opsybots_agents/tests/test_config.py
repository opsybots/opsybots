# SPDX-License-Identifier: Apache-2.0
from opsybots_agents.config import DEFAULT_ORG_CONTEXT, org_context


def test_default_when_unset(monkeypatch):
    monkeypatch.delenv("ORG_CONTEXT", raising=False)
    assert org_context() == DEFAULT_ORG_CONTEXT


def test_default_is_compliance_neutral():
    # The default must not assume HIPAA / any regulation.
    assert "hipaa" not in DEFAULT_ORG_CONTEXT.lower()


def test_env_override(monkeypatch):
    monkeypatch.setenv("ORG_CONTEXT", "Acme Health — a HIPAA-regulated telehealth platform")
    assert org_context() == "Acme Health — a HIPAA-regulated telehealth platform"
