# Opsybots — build / push / deploy helpers.
#
# Config (env or `make VAR=value`):
#   PREFIX     resource_prefix, also the ECR namespace (e.g. opsybots)   [required for image targets]
#   REGION     AWS region for ECR + Lambda                                [default: us-east-1]
#   AGENT      one of the ids in agents.manifest.json (make print-agents)
#   IMAGE_TAG  container tag to build / deploy                            [default: latest]
#
# Per-stack inputs (KMS / Slack / ECR ARNs) come from each stack's
# terraform.tfvars — copy terraform/<stack>/terraform.tfvars.example first
# and fill in the ARNs from `terraform -chdir=terraform/shared output`.

REGION    ?= us-east-1
IMAGE_TAG ?= latest
# Lambda functions run x86_64; pin the build platform so images built on an
# arm64 host (e.g. Apple Silicon) don't fail with Runtime.InvalidEntrypoint.
PLATFORM  ?= linux/amd64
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
  # VAR_FILE/STATE_ARG paths are relative to each stack's -chdir dir (e.g. terraform/shared/<name>.tfvars).
  VAR_FILE       := -var-file=$(ACCOUNT).tfvars
  STATE_ARG      := -state=terraform.$(ACCOUNT).tfstate
endif

# ECR registry account. When ACCOUNT is set we already know the id from accounts.env —
# use it directly: a $(shell) here would NOT see make's exported AWS_PROFILE and would
# resolve the ambient account, pushing images to the wrong registry. Otherwise ask STS.
CALLER_ACCOUNT = $(or $(ACCOUNT_ID),$(shell aws sts get-caller-identity --query Account --output text))
ECR_REGISTRY   = $(CALLER_ACCOUNT).dkr.ecr.$(REGION).amazonaws.com
IMAGE          = $(ECR_REGISTRY)/$(PREFIX)/$(AGENT):$(IMAGE_TAG)

.PHONY: help print-agents test ecr-login build push image deploy-shared deploy guard-account bootstrap tf-init ecr-create connect-account sync-agents check-agents cfn-lint golden lock

help:
	@echo "Opsybots make targets:"
	@echo "  make test                                       run shared + all agent test suites"
	@echo "  make build  AGENT=<a> PREFIX=<p> [IMAGE_TAG=<t>] docker build (context = repo root)"
	@echo "  make push   AGENT=<a> PREFIX=<p> [IMAGE_TAG=<t>] ECR login + push"
	@echo "  make image  AGENT=<a> PREFIX=<p>  IMAGE_TAG=<t>  build + push"
	@echo "  make deploy-shared                               terraform apply the shared stack"
	@echo "  make deploy AGENT=<a> [IMAGE_TAG=<t>]            terraform apply an agent stack"
	@echo "  make guard-account ACCOUNT=<n>                   assert caller identity matches accounts.env"
	@echo "  make bootstrap     ACCOUNT=<n>                   one-time state bucket + lock table (local state)"
	@echo "  make tf-init  ACCOUNT=<n> STACK=<s>              init a stack against its S3 backend"
	@echo "  make ecr-create ACCOUNT=<n> AGENT=<a>            pre-create an agent's ECR repo before first push"
	@echo "  make connect-account ACCOUNT=<n>                 cross-account read-only reader role"
	@echo ""
	@echo "Config: PREFIX (required for image targets), REGION (=$(REGION)), IMAGE_TAG (=$(IMAGE_TAG)), PLATFORM (=$(PLATFORM))"
	@echo "Multi-account: set ACCOUNT=<name> (see accounts.env.example) to bind AWS profile + backend.<name>.hcl + <name>.tfvars and guard caller identity."

print-agents:
	@echo $(AGENTS)

test:
	@test -n "$(strip $(AGENTS))" || { echo "AGENTS is empty - agents.manifest.json read failed"; exit 1; }
	@(cd agents/cost-watchdog && .venv/bin/pytest ../../shared/opsybots_agents/tests -q)
	@for a in $(AGENTS); do echo "== $$a =="; (cd agents/$$a && .venv/bin/pytest tests/ -q); done

ecr-login:
	aws ecr get-login-password --region $(REGION) | docker login --username AWS --password-stdin $(ECR_REGISTRY)

build:
	@test -n "$(PREFIX)" || { echo "PREFIX is required (e.g. PREFIX=opsybots)"; exit 1; }
	@test -n "$(AGENT)"  || { echo "AGENT is required (cost-watchdog|drift-watcher|iam-auditor|security-scanner)"; exit 1; }
	docker build --platform $(PLATFORM) -f agents/$(AGENT)/Dockerfile -t $(IMAGE) .

push: ecr-login
	docker push $(IMAGE)

image: build push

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
	@test -n "$(STACK)" || { echo "STACK is required (shared|cost-watchdog|drift-watcher|iam-auditor|security-scanner)"; exit 1; }
	terraform -chdir=terraform/$(STACK) init -reconfigure $(if $(ACCOUNT),$(BACKEND_CONFIG),-backend-config=../backend.hcl)

# Pre-create only the in-stack ECR repo (iam-auditor / security-scanner), so the
# image can be pushed before the image-backed Lambda is created.
ecr-create: guard-account
	@test -n "$(AGENT)" || { echo "AGENT is required"; exit 1; }
	terraform -chdir=terraform/$(AGENT) apply $(VAR_FILE) -target=aws_ecr_repository.$(subst -,_,$(AGENT))

# Cross-account reader role the dashboard assumes (local state, per-account state file).
connect-account: guard-account
	terraform -chdir=terraform/connect-account init
	terraform -chdir=terraform/connect-account apply $(VAR_FILE) $(STATE_ARG)

# Stacks read resource_prefix + ARNs from their terraform.tfvars (see *.tfvars.example).
deploy-shared: guard-account
	terraform -chdir=terraform/shared apply $(VAR_FILE)

deploy: guard-account
	@test -n "$(AGENT)" || { echo "AGENT is required (cost-watchdog|drift-watcher|iam-auditor|security-scanner)"; exit 1; }
	terraform -chdir=terraform/$(AGENT) apply $(VAR_FILE) -var image_tag=$(IMAGE_TAG)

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

# Regenerate the workspace lock and every agent's hash-pinned install input.
# BOTH build tracks (tools/build-artifacts/build_artifacts.py for customer zips,
# agents/<id>/Dockerfile for container images) install from these files, so they are the
# single place the fleet's dependency versions are decided. Run this after changing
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
