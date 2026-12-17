# Opsybots - account selection, test and manifest helpers.
#
# Config (env or `make VAR=value`):
#   ACCOUNT    an account name from accounts.env (see below)
#
# The agents are deployed by cloudformation/opsybots-onboarding.yaml, not by this Makefile.
# The Terraform targets below (bootstrap, tf-init) serve the stacks that remain under terraform/.

# The agent list is DERIVED from agents.manifest.json (the single source of
# truth) - never hand-edit it here.
AGENTS    := $(shell python3 tools/manifest/manifest.py ids)

# --- Multi-account selection (Approach B) ------------------------------------
# Optional ACCOUNT knob binds AWS_PROFILE + backend + tfvars to one name so they
# can never drift apart. Mapping lives in a gitignored accounts.env:
#   <account-name>=<account-id>:<aws-profile>
ACCOUNTS_FILE ?= accounts.env
ifdef ACCOUNT
  _ACCT_ENTRY := $(shell grep -E '^$(ACCOUNT)=' $(ACCOUNTS_FILE) 2>/dev/null | head -1 | cut -d= -f2-)
  ACCOUNT_ID  := $(word 1,$(subst :, ,$(_ACCT_ENTRY)))
  AWS_PROFILE := $(word 2,$(subst :, ,$(_ACCT_ENTRY)))
  export AWS_PROFILE
  BACKEND_CONFIG := -backend-config=../backend.$(ACCOUNT).hcl
  # VAR_FILE/STATE_ARG paths are relative to each stack's -chdir dir (i.e. <name>.tfvars inside the stack directory).
  VAR_FILE       := -var-file=$(ACCOUNT).tfvars
  STATE_ARG      := -state=terraform.$(ACCOUNT).tfstate
endif

.PHONY: help print-agents test guard-account bootstrap tf-init sync-agents check-agents cfn-lint golden golden-capture lock

help:
	@echo "Opsybots make targets:"
	@echo "  make test                                       run shared + all agent test suites"
	@echo "  make guard-account ACCOUNT=<n>                   assert caller identity matches accounts.env"
	@echo "  make bootstrap     ACCOUNT=<n>                   one-time state bucket + lock table (local state)"
	@echo "  make tf-init  ACCOUNT=<n> STACK=<s>              init a stack against its S3 backend"
	@echo ""
	@echo "Multi-account: set ACCOUNT=<name> (see accounts.env.example) to bind AWS profile + backend.<name>.hcl + <name>.tfvars and guard caller identity."

print-agents:
	@echo $(AGENTS)

test:
	@test -n "$(strip $(AGENTS))" || { echo "AGENTS is empty - agents.manifest.json read failed"; exit 1; }
	@(cd agents/cost-watchdog && .venv/bin/pytest ../../shared/opsybots_agents/tests -q)
	@for a in $(AGENTS); do echo "== $$a =="; (cd agents/$$a && .venv/bin/pytest tests/ -q); done

guard-account:
ifdef ACCOUNT
	@test -n "$(ACCOUNT_ID)" || { echo "ERROR: unknown account '$(ACCOUNT)' — add it to $(ACCOUNTS_FILE) (see accounts.env.example)"; exit 1; }
	@test -n "$(AWS_PROFILE)" || { echo "ERROR: account '$(ACCOUNT)' has no profile in $(ACCOUNTS_FILE) (expected <name>=<id>:<profile>)"; exit 1; }
	@actual="$$(aws sts get-caller-identity --query Account --output text)"; \
	  if [ "$$actual" != "$(ACCOUNT_ID)" ]; then \
	    echo "ERROR: caller identity $$actual != expected $(ACCOUNT_ID) for ACCOUNT=$(ACCOUNT) (AWS_PROFILE=$(AWS_PROFILE))"; exit 1; \
	  fi
	@echo "✓ account guard ok: ACCOUNT=$(ACCOUNT) ($(ACCOUNT_ID)), profile=$(AWS_PROFILE)"
else
	@echo "guard-account: no ACCOUNT set (single-account mode); skipping"
endif

# One-time per account: state bucket + lock table (local state, per-account file).
bootstrap: guard-account
	terraform -chdir=terraform/bootstrap init   # bootstrap uses local state; no -backend-config
	terraform -chdir=terraform/bootstrap apply $(VAR_FILE) $(STATE_ARG)

# Initialise a stack's S3 backend (ACCOUNT picks backend.<account>.hcl).
tf-init: guard-account
	@test -n "$(STACK)" || { echo "STACK is required (a directory name under terraform/)"; exit 1; }
	terraform -chdir=terraform/$(STACK) init -reconfigure $(if $(ACCOUNT),$(BACKEND_CONFIG),-backend-config=../backend.hcl)

# Regenerate the dashboard's committed agent registry from agents.manifest.json.
sync-agents:
	python3 tools/manifest/gen_dashboard.py
	python3 tools/manifest/gen_footprint.py
	python3 tools/manifest/gen_practices.py
	python3 tools/manifest/gen_fixes.py
	python3 tools/manifest/gen_template_version.py

# Golden set: score every LLM agent's severity judgment against its expected bands (#190).
# CALLS BEDROCK, so it is opt-in and deliberately NOT in CI. Run it before and after a prompt
# or model change and compare the two reports; that comparison is the point. Keeps going after
# a failing agent so one bad agent does not hide the rest, then exits non-zero.
golden:
	@test -n "$(strip $(AGENTS))" || { echo "AGENTS is empty - agents.manifest.json read failed"; exit 1; }
	@rc=0; for a in $(AGENTS); do \
		test -f agents/$$a/tests/golden.json || continue; \
		echo "=== $$a ==="; \
		( cd agents/$$a && OPSYBOTS_GOLDEN=1 .venv/bin/pytest tests/test_golden.py -q -s ) || rc=1; \
	done; exit $$rc

# Rebuild the scenario-built accounts in each agent's golden.json from its AWS-response scenarios
# (#455). Offline, no AWS and no Bedrock. AGENT=<id> limits it to one agent, and fails when that
# agent has no scenarios (a misspelled id would otherwise do nothing and exit 0); without it,
# agents with no scenarios are skipped. Expectations are never written: a new candidate needs
# one written by hand, from the rubric, and the capture lists it and exits non-zero until then.
golden-capture:
	@test -n "$(strip $(AGENTS))" || { echo "AGENTS is empty - agents.manifest.json read failed"; exit 1; }
	@test -z "$(AGENT)" || test -d agents/$(AGENT)/tests/golden_scenarios || { \
		echo "AGENT=$(AGENT): agents/$(AGENT)/tests/golden_scenarios does not exist, so there is nothing to capture" >&2; exit 1; }
	@for a in $(if $(AGENT),$(AGENT),$(AGENTS)); do \
		test -d agents/$$a/tests/golden_scenarios || continue; \
		echo "=== $$a ==="; \
		( cd agents/$$a && .venv/bin/python -m opsybots_agents.golden_scenarios capture tests ) || exit 1; \
	done

# Regenerate the workspace lock and every agent's hash-pinned install input.
# The zip build (tools/build-artifacts/build_artifacts.py) installs from these files, so they
# are the single place the fleet's dependency versions are decided. Run this after changing
# any agent's dependencies, and commit the result.
#
# --no-header: without it the file records the generating command line including the
# output path, so a re-export from another directory diffs spuriously and the CI
# drift check becomes unusable.
lock:
	uv lock
	@for agent in $(AGENTS); do \
	  echo "→ agents/$$agent/requirements.lock.txt"; \
	  uv export --package "$$agent" --no-header --frozen \
	    --no-emit-project --no-emit-package opsybots-agents --no-dev \
	    --format requirements-txt -o "agents/$$agent/requirements.lock.txt" || exit 1; \
	done
	@echo "✓ locked $(words $(AGENTS)) agents"

# Fail loud if any agent registry / CFN block / codegen / version drifts from the manifest.
# Offline by default (checks 1-4); pass ONLINE=1 to also verify published artifacts (check 5).
check-agents:
	python3 tools/manifest/check_agents.py $(if $(ONLINE),--online,)

# cfn-lint on every template, as agents-check.yml runs it (customer-edition install package decision 18).
# The pin is compiled for Python 3.12, the version CI runs, and some of its dependencies need it, so the
# virtual environment is built with that interpreter whatever python3 is on this machine.
CFN_LINT_PYTHON ?= python3.12
cfn-lint:
	$(CFN_LINT_PYTHON) -m venv .venv-cfn-lint
	.venv-cfn-lint/bin/pip install --quiet --require-hashes -r tools/manifest/cfn-lint.requirements.txt
	.venv-cfn-lint/bin/cfn-lint --config-file tools/manifest/cfn-lint.yaml
