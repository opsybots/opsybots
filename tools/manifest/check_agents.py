# SPDX-License-Identifier: BUSL-1.1
from __future__ import annotations

import ast
import fnmatch
import functools
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import NamedTuple
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gen_dashboard import render  # noqa: E402
from gen_footprint import load_cfn, render as render_footprint  # noqa: E402
from gen_practices import render_practices  # noqa: E402
from gen_fixes import render_fixes  # noqa: E402
from gen_template_version import render_template_version  # noqa: E402
from fixes import load_fixes  # noqa: E402
from manifest import Manifest, load_manifest  # noqa: E402
from practices import load_practices, load_uncatalogued  # noqa: E402
from env_contract import ENV_ABSENT_OK, reads_by_agent  # noqa: E402
import uv_lock  # noqa: E402

REPO = Path(__file__).resolve().parents[2]


class Probe(NamedTuple):
    """The outcome of one artifact HEAD request.

    `status` is an HTTP status code, or **None when no HTTP response was obtained at all**. The two
    are not interchangeable and must never be rendered the same way. This check runs at the moment
    someone is deciding whether an *immutable* publish worked, and the two outcomes call for
    opposite actions:

      * a real 403/404 means republish, or cut the next version
      * no answer means the check learned nothing, and republishing on the strength of it would be
        acting on no evidence

    The previous shape collapsed every non-HTTP exception to the int 0 and the caller rendered it
    as "artifact not published (HTTP 0)", a specific factual claim about S3 that the check had no
    evidence for, and not a real HTTP status. It fired for a whole v0.32.0 release on 54 of 54
    agent/region pairs whose artifacts were demonstrably fine, because the local trust store was
    broken.
    """

    status: int | None
    error: str | None = None


def _probe_error(exc: BaseException) -> str:
    """A one-line cause for a probe that got no HTTP response.

    urllib wraps the real cause, so `URLError(...)` alone says nothing useful; `reason` carries the
    SSLCertVerificationError or socket error that actually happened.
    """
    reason = getattr(exc, "reason", None)
    detail = str(reason if reason is not None else exc).strip()
    name = type(exc).__name__
    return f"{name}: {detail}" if detail and detail != name else name


def _http_head_probe(url: str) -> Probe:
    req = urllib.request.Request(url, method="HEAD")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return Probe(status=resp.status)
    except urllib.error.HTTPError as e:
        # An HTTP response, however unwelcome: this IS evidence about the object.
        return Probe(status=e.code)
    except Exception as e:  # noqa: BLE001 - any transport failure is "we learned nothing"
        return Probe(status=None, error=_probe_error(e))


def _looks_like_a_broken_trust_store(reason: str) -> bool:
    """The most likely cause on a developer machine, and the one with a one-line workaround.

    python.org framework builds ship an OpenSSL that expects a CA bundle at a path their installer
    does not always create, so every HTTPS probe fails while boto3 (which bundles its own CAs) and
    curl both work. Worth naming, because the symptom otherwise reads as a release problem.
    """
    return "CERTIFICATE_VERIFY_FAILED" in reason or "SSLCertVerification" in reason


def _render_unreachable(unreachable: list[tuple[str, str]]) -> list[str]:
    """Report probes that got no answer, GROUPED BY CAUSE rather than one line per probe.

    A broken trust store fails all 54 agent/region pairs identically, and 54 near-identical lines
    is how a reader learns to skim this check, which is exactly when a genuinely different failure
    gets waved through. One line per distinct cause, with a count and one example URL, keeps a
    mixed outcome (50 cert failures plus 4 timeouts) legible instead of buried.
    """
    by_reason: dict[str, list[str]] = {}
    for url, reason in unreachable:
        by_reason.setdefault(reason, []).append(url)

    n = len(unreachable)
    out = [
        f"check 5 VERIFIED NOTHING: {n} artifact probe{'s' if n != 1 else ''} got no HTTP "
        "response, so this run says nothing about whether the artifacts are published. "
        "Do NOT republish on the strength of it."
    ]
    for reason, urls in sorted(by_reason.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        out.append(f"  could not reach {len(urls)} of {n}: {reason}")
        out.append(f"    e.g. {urls[0]}")
        if _looks_like_a_broken_trust_store(reason):
            out.append(
                "    hint: this is a local CA bundle problem, not a release problem (boto3 "
                "bundles its own CAs, so `aws s3 ls` is unaffected). Retry with: "
                'SSL_CERT_FILE=$(python3 -c "import certifi;print(certifi.where())") '
                "make check-agents ONLINE=1"
            )
    return out


def _cfn_param_block(cfn: str, param: str) -> str | None:
    # Capture the block under a 2-space-indented "  <param>:" key: all 4-space-indented
    # or blank lines, up to the next 2-space sibling key or a top-level key.
    m = re.search(
        rf"^  {re.escape(param)}:\n((?:(?:    .*|[ \t]*)\n)*?)(?=^  \S|^\S|\Z)",
        cfn,
        re.MULTILINE,
    )
    return m.group(1) if m else None


#: Mirrors MAX_SEVERITY in shared/opsybots_agents/output_contract.py. Duplicated rather than
#: imported because this script runs with no agent venv on PATH and must stay import-free of the
#: shared lib; _the_contract_and_this_check_agree pins the two together so they cannot drift.
_AGENT_MAX_SEVERITY: dict[str, str] = {
    "performance-scanner": "high",
    "cost-watchdog": "high",
    "commitment-scanner": "high",
}

_SEVERITY_RANK: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _strip_yaml_comments(text: str) -> str:
    """Comment lines removed. A grep satisfied by a comment that merely NAMES a grant is how
    performance-scanner once passed the terraform arm of Check 6 while granting nothing."""
    return "\n".join(l for l in text.split("\n") if not l.lstrip().startswith("#"))


def _cfn_role_block(cfn: str, agent_id: str) -> str | None:
    """The template text of one agent's IAM role, from its RoleName to the next RoleName."""
    marker = f'RoleName: !Sub "${{ResourcePrefix}}-{agent_id}"'
    start = cfn.find(marker)
    if start < 0:
        return None
    nxt = cfn.find("RoleName: !Sub", start + len(marker))
    return cfn[start : nxt if nxt > 0 else len(cfn)]


def _cfn_function_env_names(cfn: str, base: str) -> set[str] | None:
    """Variable names directly under `<base>Function`'s Environment.Variables, comments stripped.

    None when the function block is absent (Check 3 reports that). Only the first child depth
    counts, so a nested map inside a value can never pass for a variable.
    """
    block = _cfn_param_block(cfn, f"{base}Function")
    if block is None:
        return None
    names: set[str] = set()
    variables_depth: int | None = None
    child_depth: int | None = None
    for line in _strip_yaml_comments(block).split("\n"):
        stripped = line.lstrip()
        depth = len(line) - len(stripped)
        if variables_depth is None:
            if stripped == "Variables:":
                variables_depth = depth
            continue
        if not stripped:
            continue
        if depth <= variables_depth:
            break
        if child_depth is None:
            child_depth = depth
        if depth == child_depth:
            m = re.match(r"([A-Z][A-Z0-9_]*):", stripped)
            if m:
                names.add(m.group(1))
    return names


#: The exact form Check 24 requires on every IAM role in the onboarding template. An operator's
#: pre-release canary installs the template with PermissionsBoundaryArn set, and a CI role
#: conditioned on that boundary may only manage roles carrying it, so a role without this line
#: breaks that deploy on the merge that adds it.
CFN_BOUNDARY_IF = (
    "PermissionsBoundary: !If [HasPermissionsBoundary, !Ref PermissionsBoundaryArn, "
    '!Ref "AWS::NoValue"]'
)

#: The exact form Check 24 requires on every artifact-sourced function, so an operator's
#: pre-release canary can point the whole fleet at a private artifact bucket.
CFN_ARTIFACT_BUCKET_IF = (
    'S3Bucket: !If [UseDefaultArtifactBucket, !Sub "opsybots-artifacts-${AWS::Region}", '
    "!Ref ArtifactBucket]"
)

#: The customer edition's dashboard template (install package spec 4.2). Check 3b skips it: its one
#: lambda:InvokeFunction grant is the dashboard role's on its own jobs function (Regenerate on
#: /reports), which tools/manifest/tests/test_dashboard_template.py pins exactly.
DASHBOARD_TEMPLATE = "cloudformation/opsybots-dashboard.yaml"


def _cfn_resources_of_type(cfn: str, resource_type: str) -> list[tuple[str, str]]:
    """(logical id, block text) for every top-level resource of one type."""
    out: list[tuple[str, str]] = []
    pattern = rf"(?m)^  ([A-Za-z0-9]+):\n    Type: {re.escape(resource_type)}[ \t]*$"
    for match in re.finditer(pattern, cfn):
        block = _cfn_param_block(cfn, match.group(1))
        if block is not None:
            out.append((match.group(1), block))
    return out


# An IAM action is `service:Action`: a lowercase service prefix, a colon, then a verb that may
# end in a wildcard, OR a bare `*` (a full-service wildcard like "kms:*"). Anchored on the quotes
# on BOTH ends so an ARN, which also contains colons, cannot match; keep that anchoring if this
# is ever widened further. The bare-star alternative was added after review found the verb half
# could not match a full-service wildcard at all, which made such a grant invisible to this gate
# rather than merely unmatched by policy - the worse of the two failure modes for a parity check.
_IAM_ACTION_RE = re.compile(r'"([a-z][a-z0-9-]*:(?:[A-Za-z0-9]+\*?|\*))"')

# Actions that legitimately exist in only one track, keyed by agent id, each entry a
# (direction, action) pair. Seeded from the first run of Check 22 against a known-good tree (see
# the task that added it); every entry needs a reason, because an unexplained entry is how the
# gate stops meaning anything.
#
# The direction matters: "tf_only" means the action is legitimately granted in terraform/ and
# absent from the CFN template; "cfn_only" is the reverse. A flat, non-directional table (its
# first shape, before review) meant "ignore this action for this agent" in BOTH directions at
# once, so an entry seeded to excuse a terraform-only grant would also silently swallow that same
# action name if it later showed up cfn-only instead - the opposite asymmetry, waved through by
# an exemption that was never about it.
#
# All nine of the current entries are the SAME asymmetry, all tf_only: every
# terraform/<agent>/main.tf grants secretsmanager:GetSecretValue in a `dynamic "statement"` block
# gated on `var.slack_webhook_secret_arn != ""` (a Terraform deployment can configure Slack). The CFN
# customer template (cloudformation/opsybots-onboarding.yaml) has no Slack support at all for any
# agent, so there is no CFN-side secret to grant. This is pre-existing, known IAM drift
# discovered by this gate's first run; it is intentionally left as-is rather than fixed here
# (adding or removing Slack support across nine stacks is its own change with its own live
# verification, not a side effect of adding a CI gate).
#
# An entry that stops matching any real asymmetry is reported as stale below, on the same
# reasoning as _MANUAL_PAGINATION_EXEMPTIONS: delete it rather than let it stand as a
# pre-approved hole for whatever unrelated asymmetry shows up next under that action name.
_IAM_PARITY_EXEMPT: dict[str, set[tuple[str, str]]] = {
    "cost-watchdog": {
        # Hub-only Slack notification secret; the CFN customer template has no Slack support.
        ("tf_only", "secretsmanager:GetSecretValue"),
    },
    "iam-auditor": {
        ("tf_only", "secretsmanager:GetSecretValue"),
    },
    "security-scanner": {
        ("tf_only", "secretsmanager:GetSecretValue"),
    },
    "drift-watcher": {
        ("tf_only", "secretsmanager:GetSecretValue"),
    },
    "reliability-scanner": {
        ("tf_only", "secretsmanager:GetSecretValue"),
    },
    "performance-scanner": {
        ("tf_only", "secretsmanager:GetSecretValue"),
    },
    "commitment-scanner": {
        ("tf_only", "secretsmanager:GetSecretValue"),
    },
    "sunset-scanner": {
        ("tf_only", "secretsmanager:GetSecretValue"),
    },
    "threat-scanner": {
        ("tf_only", "secretsmanager:GetSecretValue"),
    },
}


def _strip_hcl_comments(text: str) -> str:
    return re.sub(r"(?m)#.*$", "", text)


def _iam_actions(text: str) -> set[str]:
    """Every `service:Action` string in an IAM document, in either file format.

    Strip comments BEFORE calling this. A comment that merely mentions an action would
    otherwise read as a grant, which is the exact failure mode Check 6 was fooled by.
    """
    return set(_IAM_ACTION_RE.findall(text))


def _deploy_case_branch(text: str, agent: str) -> str | None:
    """The shell body of agents-deploy.yml's `<agent>)` tfvars case branch, or None.

    The pattern may be an alternation (`security-scanner|drift-watcher)`), so the agent is
    matched anywhere in it rather than only at the start.
    """
    m = re.search(
        rf"^[^\S\n]*[\w|-]*\b{re.escape(agent)}\)[^\S\n]*\n(?P<body>.*?)^[^\S\n]*;;",
        text,
        re.DOTALL | re.MULTILINE,
    )
    return m.group("body") if m else None


# A bare AWS region inside a tfvars assignment, e.g. \"us-east-1\" in an echo'd Terraform list.
_LITERAL_REGION_RE = re.compile(r"[a-z]{2}(?:-[a-z]+)+-\d")


def _deploy_choice_options(text: str) -> list[str] | None:
    # Capture the `options:` block under inputs.agent and return the `- <id>` items.
    # The workflow has exactly one `options:` (the agent choice); skip_smoke is a plain string.
    m = re.search(r"^ *options:\s*\n((?: *-\s*\S+\s*\n)+)", text, re.MULTILINE)
    if not m:
        return None
    return re.findall(r"-\s*(\S+)", m.group(1))


# Flags that consume the NEXT token, so that token is a flag value and not a package name.
_PIP_VALUE_FLAGS = {
    "-r", "--requirement", "-c", "--constraint", "--target", "-t", "--index-url", "-i",
    "--extra-index-url", "--find-links", "-f", "--platform", "--python-version",
    "--implementation", "--abi", "--prefix", "--root", "--upgrade-strategy", "--cache-dir",
}


def _pip_install_commands(dockerfile_text: str) -> list[list[str]]:
    """Every `pip install ...` invocation in a Dockerfile, tokenized, continuations joined.

    Matches `pip`, `pip3`, and versioned forms like `pip3.12` - not just the literal token
    `pip` - so `RUN pip3 install ...` cannot rename its way past this check. The match is
    prefix-agnostic, so `python -m pip install ...` is still caught too (the `pip` token is
    found wherever it sits in the line).

    Comments are stripped first, for the same reason as Checks 6 and 7: this repo has already
    been fooled once by a comment that merely mentioned a setting's name.
    """
    body = re.sub(r"(?m)#.*$", "", dockerfile_text)
    body = body.replace("\\\n", " ")
    commands = []
    for line in body.splitlines():
        tokens = line.split()
        i = 0
        while i < len(tokens):
            is_pip = re.fullmatch(r"pip[0-9.]*", tokens[i])
            if not (is_pip and i + 1 < len(tokens) and tokens[i + 1] == "install"):
                i += 1
                continue
            # A shell operator ends the pip command. Without this, a chained
            # `&& python prune_unused.py <dir>` reads as three bare package names and trips
            # the hardcoded-dependency-list arm of Check 10.
            args = tokens[i + 2 :]
            end = next(
                (j for j, arg in enumerate(args) if arg in ("&&", "||", ";", "|")), len(args)
            )
            commands.append(args[:end])
            # Resume AFTER the operator rather than moving to the next line, so a second
            # install chained onto the first cannot hide behind the truncation.
            i += 2 + end
    return commands


def _named_packages(install_tokens: list[str]) -> list[str]:
    """Bare package arguments in a `pip install` invocation, ignoring flags and their values.

    Known false positive, deliberately left as-is: `pip install --upgrade pip` reads the
    trailing `pip` as a bare package, because `--upgrade` takes no value. No Dockerfile in this
    repo uses that form, and whether upgrading pip itself inside an agent image should even be
    allowed is a policy call, not a tokenizer bug - so this is a seen-and-accepted gap, not a
    missed one.
    """
    packages, skip = [], False
    for token in install_tokens:
        if skip:
            skip = False
            continue
        if token.startswith("-"):
            if token in _PIP_VALUE_FLAGS:
                skip = True
            continue
        packages.append(token)
    return packages


def _is_apply_review_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Attribute):
        return func.attr == "apply_review"
    if isinstance(func, ast.Name):
        return func.id == "apply_review"
    return False


def _apply_review_module_binding_reason(node: ast.stmt) -> str | None:
    """If `node` is a module-scope statement in agent.py that binds the name `apply_review`,
    return why it counts as a bypass; otherwise None.

    Covers a `def`/`async def` (the original guard), an assignment whose target is the bare
    name (the lambda-assignment bypass this check was added to close), an annotated assignment,
    and an import that binds the name directly or via `as`. The import case is intentional, not
    over-strict: re-exporting the shared function through agent.py is exactly the indirection
    this guard exists to prevent, so `from opsybots_agents.output_contract import apply_review`
    inside agent.py is flagged even though it never redefines the function's body.

    Only top-level (module-scope) statements are ever passed in here: a method named
    apply_review inside a class is not reachable as agent_module.apply_review, so it is not a
    bypass and must not be flagged.
    """
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "apply_review":
        return "defines its own apply_review"
    if isinstance(node, ast.Assign) and any(
        isinstance(t, ast.Name) and t.id == "apply_review" for t in node.targets
    ):
        return "assigns apply_review at module scope (e.g. a lambda wrapper)"
    if (
        isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id == "apply_review"
    ):
        return "assigns apply_review at module scope"
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        for alias in node.names:
            bound = alias.asname or alias.name.rpartition(".")[2]
            if bound == "apply_review":
                return (
                    "imports a name bound to apply_review, re-exporting the shared function "
                    "through agent.py instead of calling opsybots_agents.output_contract."
                    "apply_review directly"
                )
    return None


def _output_contract_bindings(tree: ast.Module) -> tuple[set[str], set[str]]:
    """Scan runner.py's imports for the two shapes that legitimately reach the shared contract.

    Returns (module_aliases, bare_names):
      - module_aliases: names bound to the opsybots_agents.output_contract MODULE, via
        `from opsybots_agents import output_contract [as X]` (honoring an `as` alias) or
        `import opsybots_agents.output_contract as X` (the bare `import ...` form without `as`
        binds the top-level `opsybots_agents` package, not `output_contract`, so it is not
        recognized here - no runner uses that shape).
      - bare_names: names bound directly to the function, via
        `from opsybots_agents.output_contract import apply_review [as X]`.
    """
    module_aliases: set[str] = set()
    bare_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.module == "opsybots_agents":
                for alias in node.names:
                    if alias.name == "output_contract":
                        module_aliases.add(alias.asname or alias.name)
            elif node.module == "opsybots_agents.output_contract":
                for alias in node.names:
                    if alias.name == "apply_review":
                        bare_names.add(alias.asname or alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "opsybots_agents.output_contract" and alias.asname:
                    module_aliases.add(alias.asname)
    return module_aliases, bare_names


def _client_call_service(node: ast.AST) -> str | None:
    """If `node` is a `<something>.client("svc", ...)` call, return "svc"; else None.

    Deliberately matches on the trailing `.client` attribute rather than on a specific receiver,
    so `session.client(...)`, `boto3.client(...)` and `boto3.Session().client(...)` all count.
    The service must be a string literal - a computed service name is not statically knowable,
    and no agent uses one.
    """
    if not isinstance(node, ast.Call):
        return None
    if not (isinstance(node.func, ast.Attribute) and node.func.attr == "client"):
        return None
    if not node.args:
        return None
    first = node.args[0]
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        return first.value
    return None


def _collect_client_bindings(tree: ast.Module, into: dict[str, set[str]]) -> None:
    """Record every `X = <something>.client("svc")` binding in `tree` into `into`, name -> services.

    Two shapes cover every agent:
      - the plain assignment, `ec2 = session.client("ec2", region_name=region)`
      - the injectable-default idiom, `iam = iam or boto3.client("iam")`, where the client call
        is one arm of a BoolOp so a scanner can be handed a fake in tests.

    Only a DIRECT call arm counts. In the `account_id = args.account_id or
    session.client("sts").get_caller_identity()["Account"]` line every runner has, the client call
    is buried under a Subscript and an outer Call, so `account_id` is correctly NOT bound to sts;
    binding it would make every later `account_id.<method>()` a pagination candidate.

    A name maps to a SET of services because the map is agent-wide (see Check 9) and nothing stops
    two files from reusing a short name for different clients.
    """
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        else:
            continue
        values = node.value.values if isinstance(node.value, ast.BoolOp) else [node.value]
        services = {s for s in (_client_call_service(v) for v in values) if s}
        if not services:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                into.setdefault(target.id, set()).update(services)


# Check 9's ONLY exemption, keyed by (repo-relative module path, enclosing function, method).
#
# threat-scanner's `fetch_aggregation` drives inspector2's `nextToken` itself, in a loop bounded
# by `AGG_PAGE_CAP = 50`. That bound is deliberate and the design keeps it: a plain paginator
# would remove it, and the lens relies on the reconciliation invariant against the ACCOUNT
# aggregation to turn any shortfall into an advisory coverage finding rather than silence. The
# 2026-08-04 pagination-sweep design lists this site among the three it flagged that are NOT
# defects, and instructs that it must not be "fixed".
#
# Deliberately an explicit entry, not a heuristic. An earlier draft inferred "this is a hand-rolled
# page loop" from the enclosing function mentioning the operation's continuation token, which four
# hostile shapes walked straight through - most importantly `resp = client.describe_stacks()`
# followed by `resp.get("NextToken")` with no loop at all, which is how this bug most often ships.
# An explicit entry has no bypass, is auditable at a glance, and makes the next person who wants
# to hand-roll a loop either use a paginator or add a line here with a written justification.
#
# Scoped as tightly as the AST allows: one operation, in one function, in one file. Not the file,
# so a bare call in a sibling function is still caught; and not the function either, so adding a
# bare `inspector.list_coverage(...)` INSIDE fetch_aggregation - a different paginated operation
# that happens to share the nextToken spelling - is caught from day one rather than inheriting the
# neighbouring loop's exemption.
#
# Location alone is still not enough, because it says nothing about what the code DOES. An entry
# additionally requires the call to sit lexically inside a `for`/`while` body in that function, so
# an edit that strips the loop out of fetch_aggregation while keeping its name goes back to being
# an error instead of inheriting a pre-approved pass. Note the difference from the deleted
# heuristic: this is a structural precondition on one allowlisted call site, not a pattern test
# applied fleet-wide, so it cannot excuse anything anywhere else.
#
# Staleness is reported below: an entry that suppresses nothing must be deleted.

# Constants that bound how much a lens READS, and how each one tells the customer it bound.
# Check 12 fails on any cap-shaped constant that is not here, so a silent cap is not something
# anyone can add by forgetting.
#
# RESOURCE_ID_CAP in the shared schema is deliberately absent: it caps how many ids a finding
# CARRIES, not how much was read, and Resource.capped already records the pre-cap total on every
# finding so the dashboard renders "showing N of M" (#226). Different problem, already solved.
_DECLARED_CAPS = {
    (
        "agents/threat-scanner/src/threat_scanner/agent.py",
        "_LLM_REVIEW_CAP",
    ): "runner emits threat-llm-review-cap-<region> when the cap binds (#290)",
    (
        "agents/threat-scanner/src/threat_scanner/scanners/_aggregations.py",
        "AGG_PAGE_CAP",
    ): "reconciled against the ACCOUNT aggregation; a shortfall emits a coverage finding (#290)",
    (
        "agents/threat-scanner/src/threat_scanner/scanners/controls.py",
        "_CAP",
    ): "breaks out of pagination and says more remain, never claiming a total it did not count",
    (
        "agents/threat-scanner/src/threat_scanner/scanners/threats.py",
        "_CAP",
    ): "paginates fully then truncates, so it reports 'read N of M'",
}

_CAP_NAME = re.compile(r"(^|_)(CAP|LIMIT)($|_)")


def _looks_like_a_cap(name: str) -> bool:
    """True for a module-level constant whose NAME says it bounds a read.

    Upper-case only, so ordinary locals are untouched. MAX_* is excluded on purpose: it spells a
    retry or delta bound (DEFAULT_MAX_DELTA, AWS_MAX_ATTEMPTS) far more often than a read cap, and
    a check that cried wolf on those would get switched off.
    """
    return name.isupper() and bool(_CAP_NAME.search(name.lstrip("_")))


_MANUAL_PAGINATION_EXEMPTIONS = {
    (
        "agents/threat-scanner/src/threat_scanner/scanners/_aggregations.py",
        "fetch_aggregation",
        "list_finding_aggregations",
    ),
}


# Operations that PAGE but that botocore ships no paginator for, so the rule set above is blind
# to them by construction and would call them safe forever (#299).
#
# Making botocore the source of truth is still right: it is exhaustive, it costs no maintenance,
# and an allowlist of "operations we think paginate" would rot. This is the narrow supplement for
# the residue, and it is deliberately keyed by (service, operation) rather than by call site, so
# it covers a NEW call to one of these anywhere in the tree rather than blessing one location.
#
# The requirement is weaker than "use a paginator", because there is no paginator to use: the call
# must sit inside a `for`/`while` body, i.e. someone wrote a page loop. That is the same structural
# precondition _MANUAL_PAGINATION_EXEMPTIONS uses, and it fails closed the moment an edit strips
# the loop out.
#
# Both entries were found by reading the request/response shapes, not by grep: each accepts and
# returns a continuation token that botocore's model does not describe. Add to this list when you
# meet another; the tell is a `nextToken`/`NextMarker` in the API reference with no paginator in
# `botocore/data/<service>/*/paginators-1.json`.
_TOKEN_PAGINATED_WITHOUT_PAGINATOR = {
    ("wafv2", "list_web_acls"): "NextMarker",
    ("savingsplans", "describe_savings_plans"): "nextToken",
}


@functools.lru_cache(maxsize=None)
def _paginated_methods(service: str) -> frozenset[str] | None:
    """The boto3 method names botocore knows how to paginate for `service`.

    Returns None when botocore has never heard of the service (a typo, or a botocore too old to
    know it) - the caller must report that rather than treat it as "nothing paginates", because
    silently returning an empty set would drop the whole service out of the check's coverage.
    A real service that simply has no paginators (sts, wafv2) yields an empty frozenset.

    The operation-name-to-method-name mapping comes from botocore's own `xform_name` rather than a
    hand-rolled snake_case transform, so `ListObjectsV2` -> `list_objects_v2` and every other
    irregular spelling is exactly what boto3 itself exposes.
    """
    import botocore.session
    from botocore import xform_name
    from botocore.exceptions import DataNotFoundError, UnknownServiceError

    session = botocore.session.get_session()
    try:
        service_model = session.get_service_model(service)
    except UnknownServiceError:
        return None
    try:
        paginator_model = session.get_paginator_model(service)
    except DataNotFoundError:
        return frozenset()
    methods: set[str] = set()
    for operation in service_model.operation_names:
        try:
            paginator_model.get_paginator(operation)
        except ValueError:
            continue  # this operation has no paginator
        methods.add(xform_name(operation))
    return frozenset(methods)


def _calls_with_context(tree: ast.Module):
    """Yield `(function_name, in_loop, call)` for every Call in `tree`.

    `function_name` is the innermost enclosing def, or None at module scope. `in_loop` is True
    when the call sits lexically inside a `for`/`while` BODY (or its else-clause). Both feed
    _MANUAL_PAGINATION_EXEMPTIONS.

    A loop's own header is excluded on purpose: a `for` iterable and a `while` test are evaluated
    once, so a call there is not being repeated, and `for page in client.get_paginator(...)` is
    the paginator idiom rather than a hand-rolled loop. A nested def resets `in_loop`, because
    defining a function inside a loop does not make its body repeat.
    """

    def visit(node: ast.AST, name: str | None, in_loop: bool):
        if isinstance(node, ast.Call):
            yield name, in_loop, node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for child in ast.iter_child_nodes(node):
                yield from visit(child, node.name, False)
            return
        if isinstance(node, (ast.For, ast.AsyncFor)):
            yield from visit(node.iter, name, in_loop)
            for stmt in [*node.body, *node.orelse]:
                yield from visit(stmt, name, True)
            return
        if isinstance(node, ast.While):
            yield from visit(node.test, name, in_loop)
            for stmt in [*node.body, *node.orelse]:
                yield from visit(stmt, name, True)
            return
        for child in ast.iter_child_nodes(node):
            yield from visit(child, name, in_loop)

    yield from visit(tree, None, False)


def _function_signatures(sources) -> dict[str, list[ast.arguments]]:
    """Every function name defined anywhere in the agent, mapped to its parameter list(s).

    A name maps to a LIST because nothing stops two modules from defining the same function
    name; every signature under that name is considered, which over-approximates rather than
    silently picking one.
    """
    signatures: dict[str, list[ast.arguments]] = {}
    for _, tree in sources:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                signatures.setdefault(node.name, []).append(node.args)
    return signatures


def _propagate_client_params(sources, clients: dict[str, set[str]]) -> None:
    """Flow client bindings from call ARGUMENTS to the PARAMETER names they arrive under.

    Without this, Check 9's map is keyed by the runner's local variable name only, so a scanner
    that renames the client on the way in is invisible. `guardduty = session.client("guardduty")`
    handed to `def scan_guardduty_enabled(region, gd)` means the bare `gd.list_detectors()`
    inside matches nothing, and three real unpaginated sites survived the 2026-08-04 sweep
    exactly that way. Renaming those six parameters to match would fix the symptom for a day;
    the next scanner author picks another name.

    Runs to a fixpoint so a client that is passed on again, `scan_coverage_gap(region, tagging,
    accessanalyzer)` calling `_has_active_analyzer(accessanalyzer)`, reaches the inner parameter
    too. Callees are resolved by NAME (`scanners.scan_x(...)` matches `def scan_x`), which is all
    the AST offers without an import graph.

    Deliberately an over-approximation: a parameter name that is also an unrelated local
    somewhere else inherits the service, so the check errs toward flagging rather than toward
    silence. It cannot see a client that arrives inside a dict, a tuple, or an attribute
    (`self.gd`); no agent does that today, and such a site stays UNCHECKED rather than wrongly
    passing.
    """
    signatures = _function_signatures(sources)
    if not signatures:
        return
    calls = [n for _, tree in sources for n in ast.walk(tree) if isinstance(n, ast.Call)]
    changed = True
    while changed:
        changed = False
        for call in calls:
            func = call.func
            if isinstance(func, ast.Name):
                callee = func.id
            elif isinstance(func, ast.Attribute):
                callee = func.attr
            else:
                continue
            for args in signatures.get(callee, ()):
                positional = [a.arg for a in [*args.posonlyargs, *args.args]]
                by_name = {a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs]}
                bound: list[tuple[str, ast.expr]] = []
                for index, arg in enumerate(call.args):
                    if isinstance(arg, ast.Starred):
                        break  # positions past a *splat are not statically knowable
                    if index < len(positional):
                        bound.append((positional[index], arg))
                for keyword in call.keywords:
                    if keyword.arg in by_name:
                        bound.append((keyword.arg, keyword.value))
                for param, value in bound:
                    services: set[str] = set()
                    if isinstance(value, ast.Name):
                        services |= clients.get(value.id, set())
                    direct = _client_call_service(value)
                    if direct:
                        services.add(direct)
                    if services and not services <= clients.get(param, set()):
                        clients.setdefault(param, set()).update(services)
                        changed = True


# Check 3e: concrete actions that expose application DATA (as opposed to infrastructure metadata)
# and so must never be reachable from a Resource:"*" statement.
#
# These are CONCRETE actions, never patterns. A granted token is treated as the glob it is and
# matched AGAINST this list, which is what makes the check precise in both directions:
#
#   granted `s3:Get*`      matches s3:GetObject          -> denied
#   granted `s3:GetBucket*` matches nothing here          -> allowed (bucket config is metadata)
#   granted `lambda:GetFunction*` matches lambda:GetFunction -> denied
#   granted `lambda:GetFunctionEventInvokeConfig` matches nothing -> allowed (no env vars)
#
# Getting that wrong in the obvious direction (prefix-matching the granted token) flags
# `s3:GetBucket*` and `lambda:GetFunctionEventInvokeConfig`, both of which are legitimate and
# in use.
_WILDCARD_DENIED_DATA_PLANE: tuple[tuple[str, str], ...] = (
    ("lambda:GetFunction", "returns Environment.Variables in plaintext for every function"),
    ("lambda:GetFunctionConfiguration", "returns Environment.Variables in plaintext"),
    ("s3:ListBucket", "enumerates object KEYS, which carry customer names and record ids"),
    ("s3:GetObject", "reads object CONTENT"),
    ("secretsmanager:GetSecretValue", "reads secret material"),
    ("ssm:GetParameter", "reads parameter values, including SecureString"),
    ("ssm:GetParameters", "reads parameter values, including SecureString"),
    ("dynamodb:GetItem", "reads table items"),
    ("dynamodb:Query", "reads table items"),
    ("dynamodb:Scan", "reads table items"),
    ("dynamodb:BatchGetItem", "reads table items"),
    ("logs:GetLogEvents", "reads log CONTENT, which routinely contains PII"),
    ("logs:FilterLogEvents", "reads log CONTENT, which routinely contains PII"),
    ("kms:Decrypt", "decrypts arbitrary ciphertext under any key in the account"),
)


def _wildcard_data_plane_reason(granted: str) -> str | None:
    """Why `granted` must not appear on a Resource:"*" statement, or None if it may.

    `granted` is an IAM action token that may end in `*`, so it is the PATTERN and the denied
    list holds the concrete actions it might expand to.
    """
    for denied, reason in _WILDCARD_DENIED_DATA_PLANE:
        if fnmatch.fnmatch(denied, granted):
            return reason
    return None


def _plan_literal_names(tree: ast.Module) -> list[str]:
    """One entry per PlannedScan call that has a literal name, in walk order.

    A LIST, not a set: two calls may legitimately share a literal name (one per region branch,
    say), and Check 19's computed-name arm counts calls rather than distinct names.
    """
    names: list[str] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
            continue
        if node.func.id != "PlannedScan":
            continue
        if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            names.append(node.args[0].value)
            continue
        for kw in node.keywords:
            if kw.arg == "name" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                names.append(kw.value.value)
    return names


def plan_check_names(tree: ast.Module) -> set[str]:
    """Every literal check name declared anywhere in the module's PlannedScan calls.

    Walks the WHOLE module, not just a function named `_build_plan` - security-scanner appends a
    PlannedScan outside its plan-building function's list literal, and this must still see it.

    Literal names only. A computed name cannot appear in the catalog either, so collecting it
    would produce a Check 19 error nobody can resolve. That said, a computed name does NOT, on
    its own, make Check 19's "no literal names" arm fire: that arm only fires when EVERY
    PlannedScan call in the module has a non-literal name. A computed name sitting beside even
    one literal sibling would otherwise vanish with no error at all - which is exactly what
    plan_call_count and plan_literal_name_count exist to catch, by counting CALLS (literal or
    not, and literal only) so Check 19 can compare the two counts.
    """
    return set(_plan_literal_names(tree))


def plan_literal_name_count(tree: ast.Module) -> int:
    """How many PlannedScan(...) calls have a literal name.

    Deliberately NOT len(plan_check_names(tree)): that is a set of DISTINCT names, so two calls
    sharing one literal name would read as one literal-named call and trip Check 19's
    computed-name arm with a message ("only N have a literal name") that is simply untrue.
    """
    return len(_plan_literal_names(tree))


def plan_call_count(tree: ast.Module) -> int:
    """How many PlannedScan(...) calls exist anywhere in the module, literal name or not.

    Check 19 compares this against plan_literal_name_count(tree): when the two differ, at least
    one PlannedScan call used a computed name. Without this comparison, a computed name sitting
    beside even one literal sibling simply disappears - plan_check_names silently drops only
    that one name, `names` is still non-empty, and the "no literal names" arm (which only fires
    when EVERY name in the plan is computed) never sees a reason to complain either. A brand-new
    scanner check can ship with a computed name and never reach the checklist, with no error at
    all - the exact silent-drift failure Check 19 exists to prevent.
    """
    return sum(
        1
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "PlannedScan"
    )


# --- Check 20 support: what a finding_id is allowed to carry ------------------------------------
#
# A finding_id is treated across this product as a NON-IDENTIFYING pointer: it says which check
# fired, not what the customer owns. The support-request design (#495) rested on exactly that, and
# it was false for three of the nine agents. It survived spec review, plan review and eleven
# per-task reviews; the whole-branch review caught it only by leaving the dashboard and reading the
# Python. Nothing asserted the property, so this is that assertion.

#: Interpolations that need no classification at all. `region` is an AWS region name from a fixed,
#: public vocabulary, and it appears in 95 of the ~101 dynamic ids in the fleet, so exempting it is
#: what keeps the registry below down to the handful worth a human decision.
_FINDING_ID_SAFE_TOKENS = frozenset({"region"})

#: Approved id builders whose output is a hash rather than the parts. Only the FIRST argument (the
#: literal prefix) survives into the id, so that is the only one Check 20 inspects.
_FINDING_ID_HASHERS = frozenset({"stable_id"})

#: Every dynamic finding_id shape in the fleet that interpolates something other than `region`,
#: with its verdict, its owning agent, and a reason. A shape absent from here fails the check,
#: so a new scanner cannot invent
#: one without someone classifying it; a shape here that no longer exists in the tree fails too, so
#: the list cannot rot into a permanent excuse.
#:
#:   "vocabulary" - every interpolation is an AWS-published or in-repo enum (an instance family, a
#:                  runtime name, an event code, a service-update name), so the id still names a
#:                  CHECK and nothing the customer owns. Safe.
#:   "identifier" - carries a customer-scoped identifier. NOT safe, and grandfathered rather than
#:                  renamed: a finding_id IS the suppression key (suppressions.py matches on it),
#:                  so changing one silently orphans every suppression written against it and the
#:                  finding comes back. Each entry records what reaches the id and whether the
#:                  dashboard redactor can see it. Do NOT add to this class: hash it with
#:                  stable_id, which is what threat-scanner already does.
_FINDING_ID_TEMPLATES: dict[str, tuple[str, str, str]] = {
    # --- vocabulary: no customer identifier reaches the id ---
    "commitment-coverage-{key}": ("vocabulary", "commitment-scanner", "key comes from the _SP_PROGRAMS constant"),
    "cw-waf-unassociated-{scope.lower()}-{region}": ("vocabulary", "cost-watchdog", "WAF scope: REGIONAL or CLOUDFRONT"),
    "cw-co-rightsizing-{rtype}-{region}": ("vocabulary", "cost-watchdog", "Compute Optimizer resource type"),
    "drift-added-{slug}-{region}": ("vocabulary", "drift-watcher", "type_slug() of an AWS resource type"),
    "iam-roles-stale-{klass}": ("vocabulary", "iam-auditor", "_classify_role() bucket"),
    "perf-co-underprovisioned-{rtype}-{region}": ("vocabulary", "performance-scanner", "Compute Optimizer resource type"),
    "sun-rds-ca-expiry-{ca_id}-{region}": ("vocabulary", "sunset-scanner", "AWS-published RDS CA name, e.g. rds-ca-rsa2048-g1"),
    "sun-elasticache-engine-eol-{engine}-{version}-{region}": ("vocabulary", "sunset-scanner", "engine name + version"),
    "sun-rds-engine-eol-{engine}-{version}-{region}": ("vocabulary", "sunset-scanner", "engine name + version"),
    "sun-ec2-prev-gen-{fam}-{region}": ("vocabulary", "sunset-scanner", "instance family, e.g. m4"),
    "sun-rds-pending-{action}-{region}": ("vocabulary", "sunset-scanner", "AWS pending-maintenance action name"),
    "sun-ec2-event-{code}-{region}": ("vocabulary", "sunset-scanner", "AWS scheduled-event code"),
    # NOT a customer resource name, despite the variable being called `name`: this is
    # ServiceUpdateName, AWS's own identifier for the update, and the cluster names are in
    # resource_ids where they belong. A rule keyed on variable NAMES would have failed this one,
    # which is why Check 20 classifies the template and asks a human instead.
    "sun-elasticache-update-{name}-{region}": ("vocabulary", "sunset-scanner", "AWS ServiceUpdateName, not a resource"),
    "sun-lambda-runtime-{rt}-{region}": ("vocabulary", "sunset-scanner", "Lambda runtime id, e.g. python3.9"),
    "threat-vuln-minor-{kind}-{region}": ("vocabulary", "threat-scanner", "finding kind bucket"),
    "threat-vuln-{kind}": ("vocabulary", "threat-scanner", "kind bucket; stable_id hashes the rest of this id"),

    # --- identifier: carries customer-scoped data. Grandfathered, NOT approved. ---
    "sun-eks-version-eol-{name}-{region}": (
        "identifier",
        "sunset-scanner",
        "EKS cluster name; also in resource_ids, so the dashboard redactor reaches it",
    ),
    "sun-opensearch-engine-eol-{name}-{region}": (
        "identifier",
        "sunset-scanner",
        "OpenSearch domain name; also in resource_ids, so the redactor reaches it",
    ),
    "sun-msk-version-eol-{name}-{region}": (
        "identifier",
        "sunset-scanner",
        "MSK cluster name; also in resource_ids, so the redactor reaches it",
    ),
    "commitment-expiry-sp-{sp_id}": (
        "identifier",
        "commitment-scanner",
        "Savings Plan id; also in resource_ids, so the redactor reaches it",
    ),
    "commitment-expiry-rds-ri-{ri_id}": (
        "identifier",
        "commitment-scanner",
        "ReservedDBInstanceId, customer-chosen; also in resource_ids, so the redactor reaches it",
    ),
    # The one the redactor CANNOT reach: redaction masks a finding against its OWN resource_ids,
    # and this value is not among them. It is an opaque AWS-generated id rather than a resource
    # name, so it discloses nothing readable, but it is customer-scoped and can be carried out of
    # the scanned account un-redacted. This is the residual the gate exists to keep visible.
    "resource-policy-exposure-{fid}": (
        "identifier",
        "security-scanner",
        "Access Analyzer finding id; NOT in resource_ids, so redaction cannot reach it",
    ),
    "sun-health-{code}-{hashlib.sha256(arn.encode()).hexdigest()[:10]}": (
        "identifier",
        "sunset-scanner",
        "hashed ARN: weaker than a vocabulary token, but not in the clear",
    ),
}


def _finding_id_template(node: ast.AST) -> tuple[str, list[str]] | None:
    """The literal shape of a finding_id expression, with each interpolation rendered as {expr}.

    Returns None for a form this check does not read as an f-string. Unwraps a trailing method call
    on an f-string (`f"...".replace(" ", "_")`), which is otherwise invisible here.
    """
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        node = node.func.value
    if not isinstance(node, ast.JoinedStr):
        return None
    out: list[str] = []
    exprs: list[str] = []
    for part in node.values:
        if isinstance(part, ast.Constant):
            out.append(str(part.value))
        elif isinstance(part, ast.FormattedValue):
            expr = ast.unparse(part.value)
            exprs.append(expr)
            out.append("{" + expr + "}")
    return "".join(out), exprs


def _finding_id_sites(tree: ast.Module) -> list[tuple[int, ast.expr]]:
    """Every `finding_id=<expr>` keyword that CONSTRUCTS an id, with its line number.

    A bare Name matching a parameter of the enclosing function is a pass-through (each agent's
    `_candidate(...)` helper forwards its own argument) and is skipped. A bare Name that is NOT a
    parameter is a locally-built id and IS a construction site, so hoisting the f-string into a
    local variable does not slip past this check.
    """
    enclosing_params: dict[int, set[str]] = {}
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names = {a.arg for a in [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]}
            for node in ast.walk(fn):
                enclosing_params.setdefault(id(node), set()).update(names)

    sites: list[tuple[int, ast.expr]] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.keyword) and node.arg == "finding_id"):
            continue
        value = node.value
        if isinstance(value, ast.Constant):
            continue  # a static id names a check and nothing else
        if isinstance(value, ast.Name) and value.id in enclosing_params.get(id(node), set()):
            continue  # a helper forwarding its own parameter
        sites.append((getattr(value, "lineno", 0), value))
    return sites


SIGNING_MAPPING_HEADER = re.compile(r"^  RegionToSigningProfile:[ \t]*(#.*)?$", re.M)
PLACEHOLDER_ACCOUNT = "000000000000"


def _signing_placeholder_arn(region: str) -> str:
    """The placeholder a signed template carries for `region` until publish renders it (spec 4.5).
    The release tooling's renderer spells the same string, and a test of its own holds the two together."""
    return f"arn:aws:signer:{region}:{PLACEHOLDER_ACCOUNT}:/signing-profiles/placeholder/placeholder"


def _hcl_without_comments(src: str) -> str:
    """A Terraform file with its #, // and /* */ comments removed (newlines kept), read left to right
    as HCL does, so a comment marker inside a string is left alone."""
    out, i, n = [], 0, len(src)
    while i < n:
        if src[i] == '"':
            j = i + 1
            while j < n and src[j] not in '"\n':
                j += 2 if src[j] == "\\" else 1
            out.append(src[i : j + 1])
            i = j + 1
        elif src[i] == "#" or src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            end = n if j < 0 else j + 2
            out.append("\n" * src.count("\n", i, end))
            i = end
        else:
            out.append(src[i])
            i += 1
    return "".join(out)


def _aws_provider_regions(src: str) -> list[str]:
    """The region of every `provider "aws"` block in a Terraform file, its comments removed first, so
    neither the backend's region nor a commented-out provider counts as a provider."""
    src = _hcl_without_comments(src)
    regions = []
    for m in re.finditer(r'(?m)^[ \t]*provider[ \t]+"aws"[ \t]*\{', src):
        depth, i = 1, m.end()
        while i < len(src) and depth:
            if src[i] == '"':
                j = src.find('"', i + 1)
                i = len(src) if j < 0 else j + 1
                continue
            depth += {"{": 1, "}": -1}.get(src[i], 0)
            i += 1
        regions += re.findall(r'(?m)^[ \t]*region[ \t]*=[ \t]*"([a-z0-9-]+)"', src[m.end() : i])
    return regions


def _signing_placeholders(template: str) -> dict[str, str] | None:
    """{region: ARN} of a template's RegionToSigningProfile mapping, or None when it has none."""
    start = template.find("\n  RegionToSigningProfile:\n")
    if start < 0:
        return None
    block = []
    for line in template[start + len("\n  RegionToSigningProfile:\n") :].splitlines():
        if line.startswith("    ") or not line.strip():
            block.append(line)
            continue
        break
    return dict(re.findall(r"(?m)^    ([a-z]{2}-[a-z]+-\d):\n      ProfileVersionArn: (\S+)$", "\n".join(block)))


def run_checks(repo_root: Path, *, online: bool = False, head_status=_http_head_probe) -> list[str]:
    errors: list[str] = []

    # Check 1: manifest loads / well-formed
    try:
        m: Manifest = load_manifest(repo_root / "agents.manifest.json")
    except Exception as e:
        return [f"manifest is invalid: {e}"]

    # Shared catalog load for Checks 1b, 2c and 19: computed once so a broken
    # tools/manifest/practices.json produces ONE error, not several independent-looking lines
    # about the same root cause. Check 2c reports it; Check 19 (at the bottom of this function)
    # reports it itself only when Check 2c is skipped below (pr_path absent) and so never gets a
    # chance to. Check 1b just skips its half silently for the same reason.
    try:
        practices_catalog = load_practices(repo_root / "tools" / "manifest" / "practices.json")
        practices_catalog_error: Exception | None = None
    except (ValueError, OSError) as e:
        practices_catalog = ()
        practices_catalog_error = e

    # Check 1b: pillar values are real dashboard pillars (parsed from pillars.ts PILLARS ids)
    pillars_ts = repo_root / "tools" / "dashboard" / "lib" / "pillars.ts"
    if pillars_ts.exists():
        known = set(re.findall(r'id:\s*"([a-z]+)"', pillars_ts.read_text()))
        if not known:
            errors.append("could not parse any pillar ids from pillars.ts - check_agents.py's pillar regex may be stale")
        else:
            for a in m.agents:
                if a.pillar not in known:
                    errors.append(f"agent {a.id}: pillar '{a.pillar}' is not a known dashboard pillar {sorted(known)}")
            for p in practices_catalog:
                if p.pillar not in known:
                    errors.append(
                        f"practice {p.id}: pillar '{p.pillar}' is not a known dashboard"
                        f" pillar {sorted(known)}"
                    )

    # Check 2: codegen currency. Skipped like 1b when the dashboard tree is absent (a partial
    # checkout, or a tree the dashboard is not in), so this check only fires where the generated
    # file exists to go stale.
    gen_path = repo_root / "tools" / "dashboard" / "lib" / "agents.generated.ts"
    if gen_path.exists() and gen_path.read_text() != render(m):
        errors.append("tools/dashboard/lib/agents.generated.ts is stale - run `make sync-agents`")

    # Check 2b: footprint codegen currency. Same skip rule as Check 2. Without this, a template
    # change silently leaves the dashboard's audit page describing resources that no longer
    # exist, which is worse than describing none.
    fp_path = repo_root / "tools" / "dashboard" / "lib" / "footprint" / "template.generated.ts"
    if fp_path.exists():
        cfn_text = (repo_root / "cloudformation" / "opsybots-onboarding.yaml").read_text()
        if fp_path.read_text() != render_footprint(cfn_text, m):
            errors.append(
                "tools/dashboard/lib/footprint/template.generated.ts is stale"
                " - run `make sync-agents`"
            )

    # Check 2c: practice-catalog codegen currency. Same skip rule as Checks 2 and 2b. Without it
    # a catalog edit silently leaves the checklist describing practices nobody scans for.
    pr_path = repo_root / "tools" / "dashboard" / "lib" / "practices.generated.ts"
    if pr_path.exists():
        if practices_catalog_error is not None:
            # "missing" rather than "invalid" when the file simply is not there - "invalid"
            # implies content was read and rejected, which is not what happened.
            problem = "missing" if isinstance(practices_catalog_error, FileNotFoundError) else "invalid"
            errors.append(f"tools/manifest/practices.json is {problem}: {practices_catalog_error}")
        else:
            rendered = render_practices(practices_catalog)
            if pr_path.read_text() != rendered:
                errors.append(
                    "tools/dashboard/lib/practices.generated.ts is stale - run `make sync-agents`"
                )

    # Check 2d: remediation-catalog codegen currency. Same skip rule as Checks 2, 2b and 2c.
    # Without it a catalog edit silently leaves every finding showing the previous fix text.
    fx_path = repo_root / "tools" / "dashboard" / "lib" / "fixes.generated.ts"
    if fx_path.exists():
        try:
            fixes_catalog = load_fixes(repo_root / "tools" / "manifest" / "fixes.json")
        except (ValueError, OSError) as e:
            problem = "missing" if isinstance(e, FileNotFoundError) else "invalid"
            errors.append(f"tools/manifest/fixes.json is {problem}: {e}")
        else:
            if fx_path.read_text() != render_fixes(fixes_catalog):
                errors.append(
                    "tools/dashboard/lib/fixes.generated.ts is stale - run `make sync-agents`"
                )

    # Check 3: structural completeness (bidirectional) + CFN block presence + unpublished-default rule
    cfn_path = repo_root / "cloudformation" / "opsybots-onboarding.yaml"
    cfn = cfn_path.read_text() if cfn_path.exists() else ""
    manifest_ids = {a.id for a in m.agents}
    disk_ids = {
        p.parent.name for p in (repo_root / "agents").glob("*/pyproject.toml")
    } if (repo_root / "agents").exists() else set()
    for missing in sorted(manifest_ids - disk_ids):
        errors.append(f"manifest agent '{missing}' has no agents/{missing}/ directory")
    for orphan in sorted(disk_ids - manifest_ids):
        errors.append(f"agents/{orphan}/ exists but is not in agents.manifest.json")
    for a in m.agents:
        if not (repo_root / "terraform" / a.id / "main.tf").exists():
            errors.append(f"agent {a.id}: missing terraform/{a.id}/main.tf")
        base = a.cfn_param[len("Deploy"):] if a.cfn_param.startswith("Deploy") else a.cfn_param
        block = _cfn_param_block(cfn, a.cfn_param)
        if block is None:
            errors.append(f"agent {a.id}: CFN parameter {a.cfn_param} not found in opsybots-onboarding.yaml")
        elif not a.onboardable:
            mdef = re.search(r'Default:\s*"?(yes|no)"?', block)
            if not mdef or mdef.group(1) != "no":
                errors.append(f"agent {a.id}: not onboardable, so CFN {a.cfn_param} must have Default: \"no\"")
        if f"Create{base}:" not in cfn:
            errors.append(f"agent {a.id}: CFN condition Create{base} not found")
        if f"{base}Function:" not in cfn:
            errors.append(f"agent {a.id}: CFN resource {base}Function not found")
        fn_block = _cfn_param_block(cfn, f"{base}Function")
        if fn_block is not None and f"Condition: Create{base}" not in fn_block:
            errors.append(
                f"agent {a.id}: CFN resource {base}Function is missing 'Condition: Create{base}' "
                "(would deploy unconditionally)"
            )

    # Check 3b: an IAM role that can invoke agents must name them EXPLICITLY (#397).
    # A `<prefix>-*` invoke grant also matches `<prefix>-empty-findings-bucket`, whose handler
    # deletes every object version in the findings bucket using a bucket name taken straight from
    # the caller's payload. So the wildcard let anyone who could assume the role wipe the findings.
    # An explicit list closes that, at the cost of a list a new agent must be added to, which is
    # what the `missing` half enforces; the `extra` half is what fails on a re-introduced `-*`.
    #
    # Discovered by shape, not by path: every AWS::IAM::Role in any template under cloudformation/
    # that grants lambda:InvokeFunction. That covers templates this checkout may not have, and
    # picks up a newly added one for free. AWS::Lambda::Permission resources also carry the action
    # but grant it to a service principal rather than holding a resource list, hence the type
    # filter. Matching is by `-<agent id>` suffix so it is independent of how the ARN spells its
    # prefix.
    cfn_dir = repo_root / "cloudformation"
    for tpl in sorted(t for ext in ("*.yaml", "*.yml") for t in cfn_dir.rglob(ext)):
        if tpl.relative_to(repo_root).as_posix() == DASHBOARD_TEMPLATE:
            continue
        text = tpl.read_text()
        rel = tpl.relative_to(repo_root)
        for rm in re.finditer(r"^  (\S+):\n((?:(?:    .*|[ \t]*)\n)*?)(?=^  \S|^\S|\Z)", text, re.M):
            role, block = rm.group(1), rm.group(2)
            if "AWS::IAM::Role" not in block or "lambda:InvokeFunction" not in block:
                continue
            granted, extra = set(), set()
            # The token runs to the closing quote / whitespace / comma. `${ResourcePrefix}` means
            # braces are part of it, so a trailing unbalanced `}` (flow-style `{ ... }`) is shed
            # rather than excluded from the class, which would truncate the substitution itself.
            for tok in re.findall(r'function:([^"\s,]+)', block):
                while tok.count("}") > tok.count("{"):
                    tok = tok[:-1]
                hit = next((a.id for a in m.agents if tok.endswith("-" + a.id)), None)
                if hit:
                    granted.add(hit)
                else:
                    extra.add(tok)
            for a in m.agents:
                if a.id not in granted:
                    errors.append(
                        f"{rel}: role {role} grants lambda:InvokeFunction but does not name "
                        f"agent {a.id} (its run would be denied)"
                    )
            for tok in sorted(extra):
                errors.append(
                    f"{rel}: role {role} grants lambda:InvokeFunction on '{tok}', which is not "
                    "a manifest agent (#397: a wildcard here also reaches the function that "
                    "empties the findings bucket)"
                )

    # Check 3c: the weekly brief's Bedrock grant must sit on the role the dashboard actually
    # assumes for a connected account, which is `<prefix>-dashboard-reader`.
    #
    # This shipped WRONG once (v0.24.0): the grant went on `<prefix>-dashboard-manager`, which is
    # the fleet-lifecycle role and reads as the natural home, since invoking a model spends money
    # the way invoking an agent does. But the dashboard builds a connected account's clients from
    # the role recorded at connect time, the `-dashboard-reader`, and never assumes the manager
    # role on the brief path. Every account therefore answered AccessDenied, fell back to hub
    # Bedrock, and the whole feature was a silent no-op that the fallback itself concealed. Unit
    # tests could not catch it: they mock the SDK client and assert WHICH CLIENT OBJECT is used,
    # which is a layer below the IAM identity behind it.
    #
    # Matched by shape rather than path, like Check 3b: any AWS::IAM::Role in any template under
    # cloudformation/ whose name ends in -dashboard-manager must NOT carry a bedrock: action, and
    # any role ending in -dashboard-reader that a template defines alongside it MUST.
    for tpl in sorted(t for ext in ("*.yaml", "*.yml") for t in cfn_dir.rglob(ext)):
        text = tpl.read_text()
        for role_kind, must_have in (("reader", True), ("manager", False)):
            # Slice the template between this role's name line and the next RoleName line, which
            # is enough to attribute a statement to a role without a full CFN parse.
            role_m = re.search(rf"RoleName:.*-dashboard-{role_kind}\b", text)
            if not role_m:
                continue
            nxt = re.search(r"\n\s+RoleName:", text[role_m.end():])
            block = text[role_m.end(): role_m.end() + (nxt.start() if nxt else len(text))]
            has_bedrock = "bedrock:InvokeModel" in block
            rel = tpl.relative_to(repo_root)
            if must_have and not has_bedrock:
                errors.append(
                    f"{rel}: the -dashboard-{role_kind} role has no bedrock:InvokeModel. The "
                    f"weekly brief is generated through THIS role, so without it every brief "
                    f"falls back to hub Bedrock and the in-account inference is a silent no-op."
                )
            if not must_have and has_bedrock:
                errors.append(
                    f"{rel}: the -dashboard-{role_kind} role carries bedrock:InvokeModel. The "
                    f"brief path never assumes the manager role; move the grant to the reader, "
                    f"beside WriteReports."
                )

    # Check 3d: a policy granting compute-optimizer:Get*Recommendations must also grant the
    # underlying describe/list permissions those calls need.
    #
    # Compute Optimizer resolves the resource on the CALLER's behalf, so a Get*Recommendations
    # call is denied naming the UNDERLYING action (autoscaling:DescribeAutoScalingGroups,
    # lambda:ListFunctions, ...), never the compute-optimizer one. That indirection is what makes
    # the gap so easy to half-fix: the error names one permission, you add it, and the next call
    # in the same scanner fails on a different one. This shipped broken for the whole life of both
    # scanners and was then fixed twice in a row from symptoms, each time leaving the rest of the
    # set missing, before anyone compared the policies against AWS's own list.
    #
    # The list below is the non-compute-optimizer half of the AWS-managed
    # ComputeOptimizerReadOnlyAccess policy. organizations:* is deliberately excluded: it backs
    # GetEnrollmentStatusesForOrganization and cross-account rollups, and these agents are
    # single-account. If AWS adds a resource type to Compute Optimizer, this list needs the new
    # prerequisite alongside it.
    #
    # Both deploy tracks are checked, because they carried the identical gap: the failure is in
    # the policy, not the code, so an agent can be correct in one track and broken in the other.
    # The whole point of this check is that nothing here is discoverable from a green test run:
    # a missing grant leaves the run status "partial", not "failed".
    CO_PREREQS = (
        "ec2:DescribeInstances",
        "ec2:DescribeVolumes",
        "ecs:ListServices",
        "ecs:ListClusters",
        "autoscaling:DescribeAutoScalingGroups",
        "autoscaling:DescribeAutoScalingInstances",
        "lambda:ListFunctions",
        "lambda:ListProvisionedConcurrencyConfigs",
        "cloudwatch:GetMetricData",
        "rds:DescribeDBInstances",
        "rds:DescribeDBClusters",
    )

    def _co_missing(granted: set[str]) -> list[str]:
        """Prereqs no granted action covers. Wildcards count: `ec2:Describe*` covers
        `ec2:DescribeVolumes`, which is how the agents legitimately satisfy most of this."""
        return [p for p in CO_PREREQS if not any(fnmatch.fnmatch(p, g) for g in granted)]

    # Track 1: the per-agent Terraform stacks. Scoped per policy DOCUMENT rather than per
    # statement, since a role may legitimately split these across statements.
    for tf in sorted((repo_root / "terraform").glob("*/main.tf")):
        src = tf.read_text()
        rel = tf.relative_to(repo_root)
        for dm in re.finditer(
            r'data\s+"aws_iam_policy_document"\s+"(\w+)"\s*\{(.*?)\n\}', src, re.S
        ):
            doc, body = dm.group(1), dm.group(2)
            granted = {a for blk in re.findall(r"actions\s*=\s*\[(.*?)\]", body, re.S)
                       for a in re.findall(r'"([^"]+)"', blk)}
            if not any(g.startswith("compute-optimizer:Get") and g.endswith("Recommendations")
                       for g in granted):
                continue
            for miss in _co_missing(granted):
                errors.append(
                    f"{rel}: policy document '{doc}' grants compute-optimizer "
                    f"Get*Recommendations but not '{miss}'. Compute Optimizer denies naming the "
                    f"underlying action, and the run still reports 'partial', so this is silent."
                )

    # Track 2: the customer onboarding template, discovered by shape like Check 3b.
    for tpl in sorted(t for ext in ("*.yaml", "*.yml") for t in (repo_root / "cloudformation").rglob(ext)):
        text = tpl.read_text()
        rel = tpl.relative_to(repo_root)
        for rm in re.finditer(r"^  (\S+):\n((?:(?:    .*|[ \t]*)\n)*?)(?=^  \S|^\S|\Z)", text, re.M):
            role, block = rm.group(1), rm.group(2)
            if "AWS::IAM::Role" not in block:
                continue
            granted = set(re.findall(r'"([a-z0-9-]+:[A-Za-z0-9*]+)"', block))
            if not any(g.startswith("compute-optimizer:Get") and g.endswith("Recommendations")
                       for g in granted):
                continue
            for miss in _co_missing(granted):
                errors.append(
                    f"{rel}: role {role} grants compute-optimizer Get*Recommendations but not "
                    f"'{miss}'. Compute Optimizer denies naming the underlying action, and the "
                    f"run still reports 'partial', so this is silent."
                )

    # Check 3e: no role may grant a DATA-PLANE action on Resource:"*" (#475, #476).
    #
    # The product's central claim is that agents read infrastructure METADATA, not application
    # data, and that no findings payload carries sensitive data. Before this check that claim was
    # convention at every layer and gated at none: the security-scanner role held
    # `lambda:GetFunction*` on `Resource:"*"` (which returns Environment.Variables in plaintext for
    # every function in the account) and `s3:ListBucket` on `Resource:"*"` (object-key enumeration
    # across every bucket). Neither was ever called by any agent. They were surplus for months and
    # nothing could have told us.
    #
    # The actions below are denied ON A WILDCARD RESOURCE ONLY. Every one of them is legitimate
    # when scoped: the reader holds `lambda:GetFunction` on `${ResourcePrefix}-*`, and each agent
    # holds `s3:GetObject` and `s3:ListBucket` on the findings bucket. Scope is what separates
    # reading our own deployment from reading the customer's data, so scope is what this checks.
    #
    # Matched by shape rather than path, like Check 3b: every AWS::IAM::Role in any template under
    # cloudformation/. Statements are sliced on `- Sid:` / `- Effect:` boundaries, which is enough
    # to attribute an action to its own Resource without a full CFN parse (the same approximation
    # Check 3c makes).
    for tpl in sorted(t for ext in ("*.yaml", "*.yml") for t in cfn_dir.rglob(ext)):
        text = tpl.read_text()
        rel = tpl.relative_to(repo_root)
        for rm in re.finditer(r"^  (\S+):\n((?:(?:    .*|[ \t]*)\n)*?)(?=^  \S|^\S|\Z)", text, re.M):
            role, block = rm.group(1), rm.group(2)
            if "AWS::IAM::Role" not in block:
                continue
            # One chunk per policy statement.
            for stmt in re.split(r"\n(?=\s+- (?:Sid|Effect):)", block):
                if not re.search(r'^\s*Resource:\s*["\']?\*["\']?\s*$', stmt, re.M):
                    continue
                # Comments are how this file records why an action is ABSENT, so a comment naming
                # a denied action must not read as a grant (this check's own removals are
                # documented that way in the onboarding template).
                live = "\n".join(l for l in stmt.split("\n") if not l.lstrip().startswith("#"))
                for act in sorted(set(re.findall(r'"([a-z0-9-]+:[A-Za-z0-9*]+)"', live))):
                    hit = _wildcard_data_plane_reason(act)
                    if hit:
                        errors.append(
                            f"{rel}: role {role} grants '{act}' on Resource:\"*\" ({hit}). "
                            "Scope it to a specific resource, or drop it if nothing calls it "
                            "(#475/#476)."
                        )

    # Check 3f: the same rule as 3e, for the OTHER deployment path (#491).
    #
    # 3e read cloudformation/ only, because that is where the filed issues pointed. But the nine
    # agents reach two surfaces by disjoint paths: a self-deployed account gets the CFN template,
    # and a Terraform-managed one gets `terraform/<agent>/`. The property ("no data-plane action
    # on a wildcard resource") is not specific to CloudFormation, so a gate covering one path read
    # as though it covered the fleet. It did not: when #475/#476/#477 were fixed in the template,
    # the Terraform stacks kept every one of those grants and nothing noticed.
    #
    # HCL rather than YAML, so the slicing differs: an `aws_iam_policy_document` is a series of
    # `statement { ... }` blocks, and the wildcard marker is `resources = ["*"]` rather than
    # `Resource: "*"`. The action vocabulary and the glob semantics are shared with 3e, which is
    # the point: one _wildcard_data_plane_reason, two readers.
    # Agent stacks only, derived from the manifest so the set cannot drift. Deliberately NOT every
    # .tf under terraform/: `ci-roles` and `account-baseline` are different trust contexts (a CI
    # deploy role and account-wide security controls), where a wildcard read is often the correct
    # shape. Applying an agent-role rule to them would be noise that trains people to ignore it.
    agent_tf = [repo_root / "terraform" / a.id / "main.tf" for a in m.agents]
    for tf in sorted(t for t in agent_tf if t.exists()):
        rel = tf.relative_to(repo_root)
        text = tf.read_text()
        for sm in re.finditer(r"^  statement \{.*?\n  \}$", text, re.M | re.S):
            stmt = sm.group(0)
            if not re.search(r'resources\s*=\s*\[\s*"\*"\s*\]', stmt):
                continue
            # Comments are how these files record why an action is ABSENT (#491's own removals are
            # documented that way), so a comment naming an action must not read as a grant.
            live = "\n".join(l for l in stmt.split("\n") if not l.lstrip().startswith("#"))
            for act in sorted(set(re.findall(r'"([a-z0-9-]+:[A-Za-z0-9*]+)"', live))):
                hit = _wildcard_data_plane_reason(act)
                if hit:
                    errors.append(
                        f"{rel}: a statement with resources=[\"*\"] grants '{act}' ({hit}). "
                        "Scope it, or drop it if nothing calls it (#475/#476/#491)."
                    )

    # Check 3g: an agent's rubric may not declare a severity band its contract forbids (#489).
    #
    # MAX_SEVERITY caps three agents at `high`, because severity is ONE scale shared by all nine and
    # the dashboard rolls up across pillars, so `critical` has to mean the same thing whichever
    # agent emitted it. Two of those three nonetheless told the model, in their own rubric, that a
    # finding over $500/mo is `critical`. The model complied, the contract clamped every one, and
    # the only trace was a violation counter: on commitment-scanner it fired on 41% of findings,
    # i.e. the model's judgment was being overridden on two findings in five and nothing said so.
    #
    # cost-watchdog carried the identical contradiction and showed 0%, purely because its findings
    # in the measured account never reached the top band. That is the case for a gate rather than a
    # measurement: the roll-up only reveals the contradiction on an account whose data happens to
    # trigger it.
    #
    # Bands are parsed off the SYSTEM_PROMPT rather than a table, because the prompt IS the
    # instruction the model follows; a table agreeing with the contract while the prose disagrees
    # would leave exactly this bug in place.
    for a in m.agents:
        cap = _AGENT_MAX_SEVERITY.get(a.id)
        if cap is None:
            continue
        agent_py = next(
            (p for p in (repo_root / "agents" / a.id / "src").rglob("agent.py")), None
        )
        if agent_py is None:
            continue
        prompt_bands = set(re.findall(r"^ *- (critical|high|medium|low|info):", agent_py.read_text(), re.M))
        too_high = [b for b in prompt_bands if _SEVERITY_RANK[b] > _SEVERITY_RANK[cap]]
        for b in sorted(too_high, key=lambda x: -_SEVERITY_RANK[x]):
            errors.append(
                f"agent {a.id}: its rubric declares a '{b}' band, but the output contract caps "
                f"this agent at '{cap}' (MAX_SEVERITY). The model will comply and every such "
                "verdict will be silently clamped and counted as severity-above-ceiling (#489)."
            )

    # Check 4: version coherence (manifest == CFN ArtifactVersion default == generated)
    mcfn = re.search(r"ArtifactVersion:\s*\n\s*Type:\s*String\s*\n\s*Default:\s*(\S+)", cfn)
    cfn_ver = mcfn.group(1) if mcfn else None
    if cfn_ver != m.artifact_version:
        errors.append(f"artifact version mismatch: manifest={m.artifact_version} CFN ArtifactVersion default={cfn_ver}")
    if gen_path.exists():
        mgen = re.search(r'GENERATED_DEFAULT_ARTIFACT_VERSION = "([^"]+)"', gen_path.read_text())
        gen_ver = mgen.group(1) if mgen else None
        if gen_ver != m.artifact_version:
            errors.append(f"artifact version mismatch: manifest={m.artifact_version} generated DEFAULT={gen_ver}")

    # Check 4, the dashboard template: its four per-release lines are the manifest's version
    # (install package spec 4.4). make sync-agents writes them.
    dash = repo_root / DASHBOARD_TEMPLATE
    if dash.exists():
        text = dash.read_text()
        try:
            stale = render_template_version(text, m.artifact_version) != text
        except ValueError as e:
            errors.append(f"{DASHBOARD_TEMPLATE}: {e}")
        else:
            if stale:
                errors.append(f"{DASHBOARD_TEMPLATE}'s version lines are not {m.artifact_version}: run make sync-agents")

    # Check 25: the dashboard template offers and passes every agent (one-stack design).
    if dash.exists():
        want = {a.cfn_param for a in m.agents}
        try:
            doc = load_cfn(dash.read_text())
            offered = {k for k in (doc.get("Parameters") or {}) if k.startswith("Deploy")}
            props = ((doc.get("Resources") or {}).get("AgentsStack") or {}).get("Properties") or {}
            passed = props.get("Parameters") or {}
        except Exception as e:  # unparseable or odd shape: say so rather than crash the gate
            errors.append(f"{DASHBOARD_TEMPLATE}: check 25 could not read its Parameters or AgentsStack: {e}")
        else:
            for name in sorted(want - offered):
                errors.append(f"{DASHBOARD_TEMPLATE}: check 25: agent parameter {name} is not a parameter of the template")
            for name in sorted(offered - want):
                errors.append(f"{DASHBOARD_TEMPLATE}: check 25: parameter {name} matches no agent in the manifest")
            for name in sorted(want):
                if passed.get(name) != {"Ref": name}:
                    errors.append(
                        f"{DASHBOARD_TEMPLATE}: check 25: {name} is not passed to AgentsStack as `!Ref {name}`"
                    )
            for name in sorted(k for k in passed if k.startswith("Deploy") and k not in want):
                errors.append(f"{DASHBOARD_TEMPLATE}: check 25: AgentsStack passes {name}, which no agent in the manifest has")

    # Check 6: fleet-wide runtime settings present in BOTH deploy tracks (#185, #200).
    # These are near-identical edits across 18 places, so a missed one is invisible without
    # a guard, and a new agent would silently ship without them.
    for a in m.agents:
        tf_path = repo_root / "terraform" / a.id / "main.tf"
        if tf_path.exists():
            # Strip comments FIRST. A grep over raw text is satisfied by a comment that merely
            # MENTIONS the setting, which is exactly how performance-scanner passed this check
            # while granting no s3:ListBucket at all: its policy carried a comment explaining
            # why the grant was omitted. Found live when v0.15.0 shipped.
            tf = re.sub(r"(?m)#.*$", "", tf_path.read_text())
            tf_needles = [
                ("AWS_RETRY_MODE", "AWS_RETRY_MODE env var"),
                ("AWS_MAX_ATTEMPTS", "AWS_MAX_ATTEMPTS env var"),
                (
                    "maximum_retry_attempts",
                    "aws_lambda_function_event_invoke_config with maximum_retry_attempts",
                ),
                ("s3:ListBucket", "s3:ListBucket grant (403-vs-404 on a missing key)"),
            ]
            if a.uses_bedrock:
                tf_needles.append(("MODEL_TIER", "MODEL_TIER env var"))
            for needle, label in tf_needles:
                if needle not in tf:
                    errors.append(f"agent {a.id}: terraform/{a.id}/main.tf is missing {label}")
        # The SAME 403-vs-404 grant, on the customer path. Until #491 this was checked only in
        # terraform/, so the template was ungated on it: removing a wildcard s3:ListBucket from
        # two agent roles (#476) silently stripped their findings-bucket LIST as well, because the
        # wildcard had been covering both. Every run on an account with no suppressions file would
        # then have degraded to `partial` with a suppressions error, which is exactly the #200
        # failure the grant exists to prevent. Caught before publishing, by this check's absence
        # being noticed rather than by the check.
        role_block = _cfn_role_block(cfn, a.id)
        if role_block is not None and '"s3:ListBucket"' not in _strip_yaml_comments(role_block):
            errors.append(
                f"agent {a.id}: CFN role {a.id} is missing its findings-bucket s3:ListBucket "
                "grant, so S3 answers 403 rather than 404 for an absent suppressions key (#200)"
            )
        base = a.cfn_param[len("Deploy"):] if a.cfn_param.startswith("Deploy") else a.cfn_param
        fn_block = _cfn_param_block(cfn, f"{base}Function")
        if fn_block is not None:
            needles = ["AWS_RETRY_MODE", "AWS_MAX_ATTEMPTS"]
            if a.uses_bedrock:
                needles.append("MODEL_TIER")
            for needle in needles:
                if needle not in fn_block:
                    errors.append(f"agent {a.id}: CFN {base}Function is missing {needle}")
        if f"{base}InvokeConfig:" not in cfn:
            errors.append(
                f"agent {a.id}: CFN resource {base}InvokeConfig not found "
                "(async retries would default to 2, duplicating runs on timeout)"
            )
        role_block = _cfn_param_block(cfn, f"{base}Role")
        if role_block is not None and "s3:ListBucket" not in role_block:
            errors.append(f"agent {a.id}: CFN {base}Role is missing s3:ListBucket")

    # Check 22: action-for-action IAM parity between the two deploy tracks.
    #
    # Numbered 22 rather than 21: Check 21 was retired and its references removed; the gap
    # in the sequence is deliberate, not a mistake to renumber away.
    #
    # Check 6 asserts SPECIFIC invariants in both tracks; nothing compared the full action
    # sets, so a grant added to terraform/ and forgotten in the CloudFormation template (or
    # the reverse) passed CI and surfaced as AccessDenied on a real account. A Terraform deploy takes
    # code and IAM together on agents-deploy, but a customer takes IAM on a stack upgrade, so
    # a one-track landing is invisible until somebody else's run breaks.
    #
    # Compares only ACTION STRINGS. The two tracks legitimately differ on resources (a
    # Terraform ARN interpolation against a CFN !GetAtt), on formatting, and on comments,
    # none of which this reads.
    # (agent_id, direction, action) triples where the declared exemption actually matched a real
    # asymmetry THIS run. Used below to report a stale entry, the same bargain
    # _MANUAL_PAGINATION_EXEMPTIONS makes for Check 9: an exemption is only allowed to exist while
    # it is still excusing something real.
    iam_parity_exemptions_used: set[tuple[str, str, str]] = set()
    iam_parity_agents_checked: set[str] = set()
    for a in m.agents:
        tf_path = repo_root / "terraform" / a.id / "main.tf"
        role_block = _cfn_role_block(cfn, a.id)
        if not tf_path.exists() or role_block is None:
            continue
        iam_parity_agents_checked.add(a.id)
        tf_actions = _iam_actions(_strip_hcl_comments(tf_path.read_text()))
        cfn_actions = _iam_actions(_strip_yaml_comments(role_block))
        exempt = _IAM_PARITY_EXEMPT.get(a.id, set())
        tf_exempt = {action for direction, action in exempt if direction == "tf_only"}
        cfn_exempt = {action for direction, action in exempt if direction == "cfn_only"}
        # Raw sets BEFORE the exemption is subtracted, kept around so the staleness check below
        # can tell whether each declared exemption actually excused something this run.
        raw_tf_only = tf_actions - cfn_actions
        raw_cfn_only = cfn_actions - tf_actions
        tf_only = sorted(raw_tf_only - tf_exempt)
        cfn_only = sorted(raw_cfn_only - cfn_exempt)
        for action in tf_only:
            errors.append(
                f"agent {a.id}: IAM parity: {action} is granted in "
                f"terraform/{a.id}/main.tf but not in the CFN {a.id} role. A customer "
                "account would get AccessDenied for it after upgrading."
            )
        for action in cfn_only:
            errors.append(
                f"agent {a.id}: IAM parity: {action} is granted in the CFN {a.id} role but "
                f"not in terraform/{a.id}/main.tf. A Terraform-deployed account would get "
                "AccessDenied for it."
            )
        for action in tf_exempt & raw_tf_only:
            iam_parity_exemptions_used.add((a.id, "tf_only", action))
        for action in cfn_exempt & raw_cfn_only:
            iam_parity_exemptions_used.add((a.id, "cfn_only", action))

    # An exemption that suppressed nothing is a stale claim, and stale prose that stopped being
    # true is this repo's dominant defect shape (see _MANUAL_PAGINATION_EXEMPTIONS above). Report
    # it so the entry is deleted rather than left standing as a pre-approved hole for whatever
    # unrelated asymmetry turns up next under that same action name. Skip an agent id this run
    # never checked at all (absent tf_path or CFN role block, e.g. a pruned or synthetic tree) -
    # silence there mirrors Check 9's "silent when the file is absent entirely", since the entry
    # says nothing false about a tree that cannot exercise it either way.
    for agent_id, entries in _IAM_PARITY_EXEMPT.items():
        if agent_id not in iam_parity_agents_checked:
            continue
        for direction, action in sorted(entries):
            if (agent_id, direction, action) in iam_parity_exemptions_used:
                continue
            errors.append(
                f"check 22: the IAM parity exemption for {action} ({direction}) on agent "
                f"{agent_id} no longer suppresses anything (the grant was added to the missing "
                "track, or removed from the one that had it). Delete the entry from "
                "_IAM_PARITY_EXEMPT."
            )

    # Check 7: agents must build resources through Resource.capped (#226). Capping at the call
    # site loses the true total, which is how a finding came to claim 214 resources while
    # carrying 200. Enforced structurally so a NEW scanner cannot reintroduce it.
    agents_dir = repo_root / "agents"
    if agents_dir.exists():
        for py in sorted(agents_dir.glob("*/src/**/*.py")):
            if "test" in py.parts:
                continue
            # Comments stripped for the same reason as the terraform check above: a comment
            # mentioning Resource( or a slice must not satisfy or trip this.
            body = re.sub(r"(?m)#.*$", "", py.read_text())
            rel = py.relative_to(repo_root)
            if re.search(r"resource=Resource\(", body):
                errors.append(f"{rel} constructs Resource(...) directly; use Resource.capped(...)")
            if re.search(r"resource_ids=[^\n]*\[:\d+\]", body):
                errors.append(f"{rel} caps resource_ids at the call site; let Resource.capped own the cap")

    # Check 8: the output contract cannot be bypassed (#250).
    #   8a: no agent defines its own apply_review, so every agent gets the rules.
    #   8b: every uses_bedrock agent has an explicit MAX_DELTA entry. The runtime falls back
    #       to a permissive default so a missing entry can never crash a customer run, which
    #       means this check is the only thing that surfaces the omission.
    #   8c: every agent calls apply_review with ITS OWN AGENT_ID constant, not a string literal
    #       or another agent's id. MAX_DELTA is keyed by agent_id, so the wrong id silently
    #       widens or narrows that agent's severity clamp band; no test catches this because
    #       the run still completes and produces plausible-looking output.
    # All three parse with `ast` rather than matching text: a grep for a setting's name has
    # already been fooled once in this repo by a COMMENT that merely mentions it (see Check 6).
    llm_agents = [a for a in m.agents if a.uses_bedrock]

    for a in llm_agents:
        agent_py = repo_root / "agents" / a.id / "src" / a.package / "agent.py"
        if not agent_py.exists():
            errors.append(f"check 8a: {agent_py} is missing")
            continue
        for node in ast.parse(agent_py.read_text()).body:
            reason = _apply_review_module_binding_reason(node)
            if reason is not None:
                errors.append(
                    f"check 8a: {a.id} {reason}; it must call "
                    "opsybots_agents.output_contract.apply_review so the output contract "
                    "cannot be bypassed"
                )

    contract_py = (
        repo_root / "shared" / "opsybots_agents" / "src" / "opsybots_agents" / "output_contract.py"
    )
    if not contract_py.exists():
        errors.append(f"check 8b: {contract_py} is missing")
    else:
        configured: set[str] = set()
        for node in ast.walk(ast.parse(contract_py.read_text())):
            if isinstance(node, ast.Assign):
                targets = node.targets
            elif isinstance(node, ast.AnnAssign):
                targets = [node.target]
            else:
                continue
            if not any(isinstance(t, ast.Name) and t.id == "MAX_DELTA" for t in targets):
                continue
            if isinstance(node.value, ast.Dict):
                configured = {k.value for k in node.value.keys if isinstance(k, ast.Constant)}
        missing = {a.id for a in llm_agents} - configured
        if missing:
            errors.append(
                f"check 8b: output_contract.MAX_DELTA is missing entries for "
                f"{sorted(missing)}; the runtime default would silently apply"
            )

    for a in llm_agents:
        runner_py = repo_root / "agents" / a.id / "src" / a.package / "runner.py"
        if not runner_py.exists():
            errors.append(f"check 8c: {runner_py} is missing")
            continue
        runner_tree = ast.parse(runner_py.read_text())
        module_aliases, bare_names = _output_contract_bindings(runner_tree)
        calls = [node for node in ast.walk(runner_tree) if _is_apply_review_call(node)]
        if not calls:
            errors.append(f"check 8c: {a.id} runner.py never calls apply_review")
            continue
        for call in calls:
            func = call.func
            if isinstance(func, ast.Attribute):
                base = func.value
                if not (isinstance(base, ast.Name) and base.id in module_aliases):
                    base_desc = base.id if isinstance(base, ast.Name) else ast.dump(base)
                    errors.append(
                        f"check 8c: {a.id} runner.py calls apply_review via "
                        f"`{base_desc}.apply_review`, which must target "
                        "opsybots_agents.output_contract, not a re-export (e.g. "
                        "agent_module.apply_review defeats the contract entirely); bind it via "
                        "`from opsybots_agents import output_contract` or "
                        "`import opsybots_agents.output_contract as <alias>`"
                    )
            elif isinstance(func, ast.Name) and func.id not in bare_names:
                errors.append(
                    f"check 8c: {a.id} runner.py calls a bare `{func.id}(...)` that is not "
                    "imported from opsybots_agents.output_contract via `from "
                    "opsybots_agents.output_contract import apply_review`; the call must target "
                    "the shared module, not a re-export"
                )
            first = call.args[0] if call.args else None
            if not (isinstance(first, ast.Name) and first.id == "AGENT_ID"):
                got = ast.dump(first) if first is not None else "<no positional args>"
                errors.append(
                    f"check 8c: {a.id} runner.py calls apply_review with a first argument that "
                    f"is not its own AGENT_ID constant ({got}); this silently mis-binds the "
                    "severity clamp band to another agent's MAX_DELTA"
                )

    # Check 9: an AWS call that botocore knows how to paginate must be made through a paginator.
    # Eight agents were calling 25 list/describe operations single-shot and silently keeping only
    # the first page, so a customer with more than a page of resources got a scan that quietly
    # missed everything past it. Nothing observable goes wrong below the page size, which is why
    # it survived every test and every review, and why the class needs a structural guard rather
    # than vigilance. The count moved twice: a hand sweep found 20, this check found 2 more the
    # day it landed, and a review found the last 3 that this check could not yet see (see
    # _propagate_client_params). Counting by hand is a sample; this check is the census.
    #
    # Parsed with `ast`, not grepped, and this is load-bearing rather than stylistic: a regex
    # sweep of this same tree produced two false positives by matching
    # `evidence_query="ec2.describe_images(Owners=['self'])"` and a sibling string in
    # commitment-scanner. Those are string literals that QUOTE an API name for a finding's
    # evidence field, not calls. An ast walk only ever sees Call nodes, so they are structurally
    # invisible and the check needs no allowlist - and an allowlist is exactly what would have
    # rotted into a place to hide a real regression.
    #
    # Calls through a paginator are excluded structurally too, for free: `get_paginator` is not an
    # AWS operation name so it never matches, and `.paginate()` is invoked on the paginator object
    # (an ast.Call receiver), not on a mapped client name.
    #
    # The one deliberate hand-rolled page loop in the fleet is exempted by an explicit
    # (path, function, operation) entry - see _MANUAL_PAGINATION_EXEMPTIONS - and nothing else.
    agents_dir = repo_root / "agents"
    if agents_dir.exists():
        try:
            import botocore  # noqa: F401
        except Exception as e:
            # NEVER skip here. botocore is the sole source of truth for which operations
            # paginate, so without it this check knows nothing and must say so. A guard that
            # quietly passes when its data source is missing is worse than no guard: #249 shipped
            # one verified no-op guard already, and it read green for weeks.
            errors.append(
                f"check 9: botocore is not importable ({type(e).__name__}: {e}), so the "
                "pagination guard could NOT run and this tree is UNCHECKED. Install botocore "
                "(CI does this in .github/workflows/agents-check.yml) and re-run."
            )
        else:
            exemptions_used: set[tuple[str, str | None, str]] = set()
            # Every unit that ships AWS calls, not just the nine agents. The shared lib's code
            # runs INSIDE all nine, so one unpaginated call added there would be unguarded in
            # nine places at once - the widest blast radius in the tree (#299). It makes no
            # paginated calls today (get_object, put_object, assume_role, get_secret_value), so
            # this finds nothing now; it closes the hole before something lands in it.
            #
            # Each root gets its OWN client map, which costs nothing here: the shared lib binds
            # clients with the same `s3 = s3 or boto3.client("s3")` idiom the agents use, so
            # _collect_client_bindings sees them without any cross-root flow.
            scan_roots = [p for p in sorted(agents_dir.glob("*")) if p.is_dir()]
            shared_root = repo_root / "shared" / "opsybots_agents"
            if shared_root.is_dir():
                scan_roots.append(shared_root)

            for agent_dir in scan_roots:
                sources: list[tuple[Path, ast.Module]] = []
                for py in sorted(agent_dir.glob("src/**/*.py")):
                    if any(part.startswith("test") for part in py.relative_to(agent_dir).parts):
                        continue
                    try:
                        sources.append((py, ast.parse(py.read_text())))
                    except SyntaxError as e:
                        errors.append(f"check 9: {py.relative_to(repo_root)} does not parse: {e}")

                # The variable-to-service map is AGENT-WIDE, not per-file. Every agent builds its
                # clients in runner.py and passes them into scanner functions as bare, unannotated
                # parameters (`def scan_eks_version_eol(region, eks, ...)`), so a per-file map
                # would see only a parameter name and miss nearly every real call site.
                #
                # It is then keyed by NAME, so it only sees such a call when the parameter happens
                # to be spelled like the runner's local. _propagate_client_params closes that by
                # flowing each binding along call arguments into the parameter names they arrive
                # under, to a fixpoint.
                clients: dict[str, set[str]] = {}
                for _, tree in sources:
                    _collect_client_bindings(tree, clients)
                _propagate_client_params(sources, clients)

                for service in sorted({s for names in clients.values() for s in names}):
                    if _paginated_methods(service) is None:
                        errors.append(
                            f"check 9: {agent_dir.name} builds a client for '{service}', which "
                            "botocore does not recognize as an AWS service, so its calls are "
                            "UNCHECKED for pagination. Fix the service name, or upgrade botocore "
                            "if the service is newer than the installed version."
                        )

                for py, tree in sources:
                    rel = py.relative_to(repo_root)
                    for enclosing, in_loop, node in _calls_with_context(tree):
                        func = node.func
                        if not isinstance(func, ast.Attribute):
                            continue
                        if not isinstance(func.value, ast.Name):
                            continue
                        for service in sorted(clients.get(func.value.id, ())):
                            methods = _paginated_methods(service) or frozenset()
                            if func.attr not in methods:
                                # botocore does not paginate this operation. Usually that ends
                                # it, but a few operations page with a token botocore ships no
                                # paginator for, so they need a hand-rolled loop (#299).
                                token = _TOKEN_PAGINATED_WITHOUT_PAGINATOR.get((service, func.attr))
                                if token is not None and not in_loop:
                                    errors.append(
                                        f"check 9: {rel}:{node.lineno} calls "
                                        f"{func.value.id}.{func.attr}(...) once, but "
                                        f"{service}.{func.attr} pages with '{token}' and "
                                        "botocore ships no paginator for it - this reads only "
                                        "the first page. Wrap it in an explicit page loop that "
                                        f"follows '{token}' until it is absent."
                                    )
                                    break
                                continue
                            exemption = (rel.as_posix(), enclosing, func.attr)
                            if in_loop and exemption in _MANUAL_PAGINATION_EXEMPTIONS:
                                exemptions_used.add(exemption)
                                break
                            errors.append(
                                f"check 9: {rel}:{node.lineno} calls "
                                f"{func.value.id}.{func.attr}(...) directly, but botocore "
                                f"paginates {service}.{func.attr} - this reads only the "
                                f'first page. Use {func.value.id}.get_paginator'
                                f'("{func.attr}").paginate(...) and accumulate every page.'
                            )
                            break

            # An exemption that suppresses nothing is a stale claim, and stale prose that stopped
            # being true is this repo's dominant defect shape. Report it so the entry is deleted
            # rather than left standing as a pre-approved hole for the next bare call in that
            # function. Silent when the file is absent entirely, which is how the unit tests'
            # synthetic trees and any pruned tree look.
            for path, function, method in sorted(_MANUAL_PAGINATION_EXEMPTIONS - exemptions_used):
                if (repo_root / path).exists():
                    errors.append(
                        f"check 9: the manual-pagination exemption for {method} in {function} "
                        f"({path}) no longer suppresses anything (renamed, removed, or now going "
                        "through a paginator). Delete the entry from "
                        "_MANUAL_PAGINATION_EXEMPTIONS."
                    )

    # Check 5 (online): every onboardable agent's zip is published in every home region.
    #
    # A probe that got no answer is reported SEPARATELY from one that got a non-200. Both still
    # fail the run (a release gate that verified nothing must not read green), but only the second
    # is a statement about the artifacts. See Probe.
    if online:
        unreachable: list[tuple[str, str]] = []
        for a in m.agents:
            if not a.onboardable:
                continue
            for region in m.home_regions:
                url = (f"https://opsybots-artifacts-{region}.s3.{region}.amazonaws.com/"
                       f"agents/{m.artifact_version}/{a.id}.zip")
                probe = head_status(url)
                if probe.status is None:
                    unreachable.append((url, probe.error or "unknown error"))
                elif probe.status != 200:
                    errors.append(
                        f"agent {a.id}: artifact not published (HTTP {probe.status}) at {url}"
                    )
        if unreachable:
            errors.extend(_render_unreachable(unreachable))

    # Check 6: agents-deploy.yml choice list == manifest ids + "all"
    wf_path = repo_root / ".github" / "workflows" / "agents-deploy.yml"
    if wf_path.exists():
        opts = _deploy_choice_options(wf_path.read_text())
        if opts is None:
            errors.append(
                "could not parse the agent choice list from agents-deploy.yml - "
                "check_agents.py's options regex may be stale"
            )
        else:
            expected = {a.id for a in m.agents} | {"all"}
            got = set(opts)
            missing = sorted(expected - got)
            extra = sorted(got - expected)
            if missing or extra:
                detail = []
                if missing:
                    detail.append(f"missing {missing}")
                if extra:
                    detail.append(f"unexpected {extra}")
                errors.append(
                    "agents-deploy.yml choice list is out of sync with the manifest: "
                    + "; ".join(detail)
                )

    # Check 6b: drift-watcher scans the artifact regions, DERIVED from the manifest.
    # drift-watcher is the only agent whose job is noticing a resource appear, so its region set
    # has to track wherever we ship customer-facing infrastructure. Spelling that list out here
    # would make it another place the artifact regions must be kept in step, which is how the
    # region expansion already drifted: agents-publish.yml hardcoded ARTIFACT_REGIONS and a
    # workflow env beats the Makefile's `?=`, so the lists silently disagreed (#407).
    if wf_path.exists():
        branch = _deploy_case_branch(wf_path.read_text(), "drift-watcher")
        if branch is not None and "scanned_regions" in branch:
            for line in branch.splitlines():
                if "scanned_regions" not in line:
                    continue
                if _LITERAL_REGION_RE.search(line):
                    errors.append(
                        "agents-deploy.yml hardcodes drift-watcher's scanned_regions; derive it "
                        "from the manifest (`manifest.py regions`) so it tracks the artifact "
                        "regions instead of becoming another list to keep in step"
                    )
            if not re.search(r"manifest\.py\s+regions", wf_path.read_text()):
                errors.append(
                    "agents-deploy.yml sets drift-watcher's scanned_regions without reading "
                    "`manifest.py regions`; the manifest is the source of truth for the "
                    "artifact regions"
                )

    # Check 10: the dependency set is declared in ONE place (#254). Before this, the same set
    # was declared three times with nothing comparing them, and the container-image build and
    # the customer zip built thirteen minutes apart already differed in boto3, botocore and packaging.
    #
    # This half is deliberately stdlib-only, because it runs in the `check` job where uv is not
    # installed. It catches STRUCTURAL bypass: a reintroduced hardcoded list, a Dockerfile
    # reading the wrong agent's file, an unhashed pin. It cannot see STALENESS (a lock that no
    # longer matches pyproject.toml); `uv lock --check` in the workflow covers that, and neither
    # check can see the other's failure.
    lock_path = repo_root / "uv.lock"
    if not lock_path.exists():
        errors.append("check 10: uv.lock is missing; run `make lock` and commit it")
    else:
        locked = uv_lock.locked_versions(repo_root)
        builder = repo_root / "tools" / "build-artifacts" / "build_artifacts.py"
        if builder.exists():
            # Comments stripped for the same reason as Checks 6 and 7: a comment that merely
            # names a constant must not satisfy or trip this.
            body = re.sub(r"(?m)#.*$", "", builder.read_text())
            for gone in ("BASE_DEPS", "LLM_DEPS", "NO_LLM_AGENTS"):
                if gone in body:
                    errors.append(
                        f"check 10: build_artifacts.py still declares {gone}; the zip's "
                        "dependency set must come from agents/<id>/requirements.lock.txt"
                    )
            if "requirements.lock.txt" not in body or "--require-hashes" not in body:
                errors.append(
                    "check 10: build_artifacts.py must install with --require-hashes from "
                    "requirements.lock.txt"
                )

        for a in m.agents:
            req = repo_root / "agents" / a.id / "requirements.lock.txt"
            if not req.exists():
                errors.append(
                    f"check 10: agent {a.id} has no requirements.lock.txt; run `make lock`"
                )
                continue
            for name, version in uv_lock.requirement_pins(req).items():
                if name not in locked:
                    errors.append(
                        f"check 10: agent {a.id} pins {name}=={version}, which is not in "
                        "uv.lock; the requirements file was not exported from the lock"
                    )
                elif locked[name] != version:
                    errors.append(
                        f"check 10: agent {a.id} pins {name}=={version} but uv.lock has "
                        f"{locked[name]}; run `make lock` and commit the result"
                    )
            bare = uv_lock.requirements_without_hashes(req)
            if bare:
                errors.append(
                    f"check 10: agent {a.id} has pins with no --hash ({', '.join(bare)}); "
                    "an unhashed pin lets a substituted wheel install silently"
                )

            dockerfile = repo_root / "agents" / a.id / "Dockerfile"
            if not dockerfile.exists():
                errors.append(f"check 10: agent {a.id} has no Dockerfile")
                continue
            df = re.sub(r"(?m)#.*$", "", dockerfile.read_text())
            installs = _pip_install_commands(dockerfile.read_text())
            if not installs:
                errors.append(
                    f"check 10: agent {a.id} Dockerfile has no pip install; it must install "
                    "from agents/<id>/requirements.lock.txt"
                )
            for tokens in installs:
                if "--require-hashes" not in tokens:
                    errors.append(
                        f"check 10: agent {a.id} Dockerfile has a pip install without "
                        "--require-hashes; an unhashed install lets a substituted wheel in"
                    )
                if not any(t in ("-r", "--requirement") for t in tokens):
                    errors.append(
                        f"check 10: agent {a.id} Dockerfile has a pip install that does not use "
                        "-r; it must install from agents/<id>/requirements.lock.txt"
                    )
                named = _named_packages(tokens)
                if named:
                    errors.append(
                        f"check 10: agent {a.id} Dockerfile pip-installs {named} by name; every "
                        "dependency must come from agents/<id>/requirements.lock.txt so both "
                        "build tracks resolve identically"
                    )
            referenced = set(re.findall(r"agents/([a-z0-9-]+)/requirements\.lock\.txt", df))
            if referenced != {a.id}:
                other = ", ".join(sorted(referenced - {a.id})) or "nothing"
                errors.append(
                    f"check 10: agent {a.id} Dockerfile reads {other} rather than its own "
                    "requirements.lock.txt; the image would build with the wrong dependency set"
                )

    # Check 11: no real AWS account id in the tree that ships public.
    #
    # A real AWS account id reached agents/sunset-scanner/tests/test_maintenance.py and sat
    # there across three branches. The export's leak-scan DID catch it, but export-gate was then
    # neither required nor unfiltered, so it stayed red and blocked nothing. export-gate now runs on
    # every pull request as a required check (customer-edition G J4); this guard stays because it
    # covers what the leak-scan cannot (below) and fails earlier, in the agents' own check.
    #
    # This also covers a case the leak-scan structurally cannot: its denylist enumerates the three
    # accounts we happen to know about, so a NEW real account id would pass it silently. This
    # rejects any 12-digit id that is not a recognized placeholder, so an unknown one fails closed.
    #
    # Scoped to agents/ and shared/, which is what agent authors write and where the defect
    # occurred. Generated requirements.lock.txt files are skipped: they are full of sha256 hashes
    # whose hex happens to contain long digit runs, which would swamp this in false positives.
    # Measured at the time this landed: 106 twelve-digit runs in scope, 99 of them placeholders.
    #
    # TRACKED files only, via `git ls-files`, because tracked is exactly what a committed change
    # ships: the export stages the tree with `git ls-files --cached --others --exclude-standard`
    # (#304; no longer `git archive HEAD`). Walking the directory instead would flag
    # agents/<id>/out/*.json, the gitignored output of a local scan, which genuinely contains real
    # account ids and genuinely never leaves the machine. Shelling to git is safe here in a way it
    # would not be for Check 10: check_agents.py only ever runs from a checkout.
    placeholder_ids = {
        "123456789012",  # AWS's canonical documentation example, the convention in this repo
        "111122223333",  # AWS's second documentation example
        "111111111111",
        "222222222222",
        "222233334444",
        "000000000000",
    }
    # Exactly 12 digits, not part of a longer run: an account id is 12, and a 13-digit number is
    # something else (a timestamp, a size) rather than a redacted account.
    account_id_re = re.compile(r"(?<![0-9])[0-9]{12}(?![0-9])")
    tracked = subprocess.run(
        ["git", "ls-files", "--", "agents", "shared"],
        cwd=repo_root, capture_output=True, text=True, check=False,
    )
    if tracked.returncode != 0:
        errors.append(
            "check 11: `git ls-files` failed, so the public-tree account-id scan could not run; "
            "a guard that cannot read its input must fail loudly rather than pass quietly"
        )
    else:
        for rel in sorted(tracked.stdout.split()):
            if rel.endswith("requirements.lock.txt"):
                continue
            try:
                text = (repo_root / rel).read_text()
            except (UnicodeDecodeError, OSError):
                continue  # binary or unreadable; nothing account-shaped to find
            found = {m for m in account_id_re.findall(text) if m not in placeholder_ids}
            if found:
                errors.append(
                    f"check 11: {rel} contains what looks like a real AWS account id "
                    f"({', '.join(sorted(found))}); this tree ships PUBLIC. Use a placeholder "
                    f"such as 123456789012, or add it to placeholder_ids if it is synthetic"
                )

    caps_seen: set[tuple[str, str]] = set()

    # Check 12: a lens that CAPS how much it reads must declare the cap (#297).
    #
    # threat-scanner's vulnerabilities lens once paged list_findings severity-sorted and stopped
    # at 500, silently reading 500 of 148,813 findings. Its 92%-critical output was an artifact of
    # the cap, not the account, and nothing in the run said so. #290 fixed threat-scanner: every
    # cap it still has emits a coverage finding when it BINDS, so the ungraded tail reaches the
    # customer. That fix was per-agent, and nothing stops the next silent cap.
    #
    # A read cap is not wrong. A read cap nobody is told about is, because it turns "we looked and
    # this is what is there" into "we looked at some of it", and those are indistinguishable in the
    # output. So this does not ban caps; it requires each one to be REGISTERED with how it declares
    # itself, which forces the author to have an answer.
    #
    # Deliberately name-based rather than clever. Anything a reader would call a cap is a cap, and
    # a constant renamed to dodge this check is a deliberate act rather than an oversight, which is
    # the same bargain _MANUAL_PAGINATION_EXEMPTIONS makes.
    for agent_dir in sorted(d for d in (repo_root / "agents").glob("*") if d.is_dir()):
        for py in sorted(agent_dir.glob("src/**/*.py")):
            rel = py.relative_to(repo_root).as_posix()
            try:
                tree = ast.parse(py.read_text())
            except (SyntaxError, OSError):
                continue  # Check 9 already reports an unparseable module
            for node in tree.body:
                if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                    continue
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if not isinstance(target, ast.Name) or not _looks_like_a_cap(target.id):
                        continue
                    if (rel, target.id) in _DECLARED_CAPS:
                        caps_seen.add((rel, target.id))
                        continue
                    errors.append(
                        f"check 12: {rel}:{node.lineno} defines {target.id}, which bounds how "
                        "much this lens reads. A cap the customer is not told about turns a "
                        "partial scan into what looks like a complete one. Emit a finding when it "
                        "BINDS (see threats.py's 'Only the N most severe of M' coverage finding), "
                        "then register it in _DECLARED_CAPS with how it declares itself."
                    )

    for entry in sorted(_DECLARED_CAPS):
        if entry not in caps_seen and (repo_root / entry[0]).exists():
            errors.append(
                f"check 12: the declared-cap entry for {entry[1]} in {entry[0]} no longer matches "
                "anything (renamed or removed). Delete it from _DECLARED_CAPS."
            )

    # Check 13: a declared scan mode must be reachable in BOTH deploy tracks, and the runner must
    # know it (#310).
    #
    # security-scanner is one Lambda behind two schedules that differ ONLY by the `mode` in their
    # invoke input. That splits the mode across four places with nothing joining them: the
    # manifest (what the dashboard offers), the per-agent Terraform stack (the container deploy's rules), the
    # CFN template (every customer's rules), and the runner's own tier registry. Three of those
    # four are the standard two-track drift this file exists to catch, and the fourth is worse:
    # an invoke input naming a mode the runner does not know silently falls through
    # `mode in s.tiers` to an EMPTY PLAN, so the run succeeds, writes zero findings, and looks
    # exactly like a clean account.
    #
    # Matched on the invoke INPUT rather than the rule name, because the input is what the Lambda
    # actually reads. Rule names carry the mode by convention only, and that convention is not
    # even distinguishable from the region suffix every other agent uses.
    cfn_text = (repo_root / "cloudformation" / "opsybots-onboarding.yaml").read_text()
    for agent in m.agents:
        if not agent.scan_modes:
            continue
        tf = repo_root / "terraform" / agent.id / "main.tf"
        # Comments stripped before matching, for the reason Checks 6 and 7 do it: a comment
        # EXPLAINING why a mode is absent would otherwise satisfy the check that exists to
        # catch its absence (PR #233).
        tf_text = re.sub(r"(?m)#.*$", "", tf.read_text()) if tf.exists() else ""
        runner_py = repo_root / "agents" / agent.id / "src" / agent.package / "runner.py"
        runner_text = runner_py.read_text() if runner_py.exists() else ""
        for mode in agent.scan_modes:
            # Both tracks encode the mode as a JSON-ish `mode` key in the target input; the
            # quoting and spacing differ (HCL jsonencode vs a YAML single-quoted literal), so
            # match the pair rather than either file's exact formatting.
            invokes = re.compile(r'mode"?\s*[=:]\s*"%s"' % re.escape(mode))
            if not invokes.search(tf_text):
                errors.append(
                    f"check 13: {agent.id} declares scan mode {mode!r} in agents.manifest.json, "
                    f"but no EventBridge target in terraform/{agent.id}/main.tf invokes it. "
                    "That deploy track would never run that tier."
                )
            if not invokes.search(cfn_text):
                errors.append(
                    f"check 13: {agent.id} declares scan mode {mode!r}, but no schedule in "
                    "cloudformation/opsybots-onboarding.yaml invokes it. Every CUSTOMER account "
                    "would be missing that tier while the dashboard offers a Run Now button for it."
                )
            if f'"{mode}"' not in runner_text:
                errors.append(
                    f"check 13: {agent.id} declares scan mode {mode!r}, but "
                    f"{runner_py.relative_to(repo_root).as_posix()} never mentions it. A mode the "
                    "runner does not know selects an EMPTY scan plan, so the run succeeds with "
                    "zero findings and is indistinguishable from a clean account."
                )

    # Check 14: an agent that adopted a Rubric table must route EVERY candidate through it (#319).
    #
    # reliability-scanner and performance-scanner drafted every severity as a bare string literal
    # until #319. That is invisible in review and invisible in the tests, because a constant draft
    # produces a perfectly plausible finding; what it destroys is the output contract's delta
    # clamp, which is anchored to the draft. Plus or minus two levels off a constant `low` spans
    # `info..high`, so the clamp bounded nothing about the account and the severity a customer saw
    # was in practice the LLM's alone.
    #
    # The same is true of a missing ceiling, one level further on: a finding with no
    # `metadata.severity_ceiling` is bounded only by the agent-wide MAX_SEVERITY, which for
    # reliability-scanner does not exist. So a new scanner that forgets `.with_ceiling(...)` is
    # unbounded, and nothing else would say so.
    #
    # Scoped by DETECTION rather than by a hardcoded pair of agent ids, so a third agent adopting
    # Rubric is covered the day it does. Parsed with `ast` for the reason Check 8 gives: a grep for
    # a name has already been fooled in this repo by a comment that merely mentions it.
    for a in m.agents:
        sev_py = repo_root / "agents" / a.id / "src" / a.package / "severity.py"
        if not sev_py.exists() or "Rubric" not in sev_py.read_text():
            continue
        for py in sorted((repo_root / "agents" / a.id / "src").glob("**/*.py")):
            if "test" in py.parts:
                continue
            rel = py.relative_to(repo_root).as_posix()
            for node in ast.walk(ast.parse(py.read_text())):
                if not (isinstance(node, ast.Call) and _is_candidate_call(node)):
                    continue
                kwargs = {k.arg: k.value for k in node.keywords if k.arg}
                drafted = kwargs.get("severity_str")
                if isinstance(drafted, ast.Constant):
                    errors.append(
                        f"check 14: {rel} line {node.lineno} drafts severity_str="
                        f"{drafted.value!r} as a literal. {a.id} has a Rubric table in "
                        f"severity.py; draft through it (<RUBRIC>.severity(count)) so the "
                        "output contract's delta clamp has a real anchor."
                    )
                meta = kwargs.get("metadata")
                if not _is_with_ceiling_call(meta):
                    errors.append(
                        f"check 14: {rel} line {node.lineno} builds a candidate whose metadata "
                        f"does not go through <RUBRIC>.with_ceiling(...). {a.id} findings are "
                        "bounded ONLY by their per-finding ceiling, so one that omits it can be "
                        "graded to any level the delta clamp permits."
                    )

    # Check 15: inference config lives in one place, and never routes worldwide (2026-08-30).
    #   a) an agent reintroducing its own model id, region or price constant means a tier change
    #      runs one model while billing for another;
    #   b) a `global.` profile routes a customer's findings worldwide while the product claims a
    #      geography;
    #   c) a launch region the geo mapping does not cover either crashes at first inference or
    #      silently falls through;
    #   d) a BedrockModel(...) built without an explicit model_id= silently inherits Strands'
    #      own DEFAULT_BEDROCK_MODEL_ID, which is a `global.` profile. That string is never
    #      written in OUR source, so (b)'s grep cannot see this failure mode; only ast can.
    # Comments are stripped first, as in Checks 6 and 7: a comment merely mentioning a setting
    # has already fooled a grep in this repo.
    banned_py = ("BEDROCK_MODEL_ID", "BEDROCK_REGION", "_BEDROCK_PRICE_")
    agents_dir = repo_root / "agents"
    if agents_dir.exists():
        for py in sorted(agents_dir.glob("*/src/**/*.py")):
            if "test" in py.parts:
                continue
            raw = py.read_text()
            body = re.sub(r"(?m)#.*$", "", raw)
            rel = py.relative_to(repo_root)
            for token in banned_py:
                if token in body:
                    errors.append(
                        f"{rel} defines {token}; inference config belongs in "
                        "opsybots_agents.inference"
                    )
            # (d): parsed with ast for the reason Check 8 gives: a text match cannot reliably
            # tell a keyword argument from a substring sitting in a comment or a docstring.
            try:
                tree = ast.parse(raw)
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and _is_bedrock_model_call(node)):
                    continue
                if not any(kw.arg == "model_id" for kw in node.keywords):
                    errors.append(
                        f"{rel} line {node.lineno} constructs BedrockModel without an explicit "
                        "model_id, so it would inherit Strands' default `global.` profile and "
                        "route worldwide"
                    )

    # Every runner assigns all three llm_status values, so a fallback run is distinguishable from
    # a graded one. Enforced here rather than per-agent because no agent has a boto3 mock harness
    # for runner.run(), and this is a fleet-wide invariant, which is what this file is for.
    for a in m.agents:
        runner = next(
            (p for p in (repo_root / "agents" / a.id / "src").glob("**/runner.py")), None
        )
        if runner is None:
            continue
        body = re.sub(r"(?m)#.*$", "", runner.read_text())
        wanted = (
            ['llm_status="disabled"']
            if not a.uses_bedrock
            else ['llm_status = "reviewed"', 'llm_status = "fallback"', 'llm_status = "disabled"']
        )
        for literal in wanted:
            if literal not in body:
                errors.append(f"agent {a.id}: runner.py never assigns {literal}")

    # No global. profile anywhere. It routes worldwide; the product promises a geography.
    # shared/ and tools/dashboard/ are in the roots because they are where the id is actually
    # COMPOSED: inference.py builds `<geo>.<base model>` and brief-narrative.ts mirrors it, so a
    # scan that skipped them left the two authoring sites unguarded. Comments are stripped for the
    # reason Check 6 gives; the excluded directories below carry vendored or generated code (e.g.
    # strands' own DEFAULT_BEDROCK_MODEL_ID, which legitimately says "global." and never ships).
    for root in (
        repo_root / "agents",
        repo_root / "shared",
        repo_root / "terraform",
        repo_root / "cloudformation",
        repo_root / "tools" / "dashboard",
    ):
        if not root.exists():
            continue
        for f in _walk_sources(root, (".py", ".tf", ".yaml", ".ts", ".tsx")):
            if "test" in f.parts:
                continue
            if "global.anthropic." in re.sub(r"(?m)(#|//).*$", "", f.read_text()):
                errors.append(
                    f"{f.relative_to(repo_root)} references a global. inference profile, which "
                    "routes worldwide; use the region's geo profile"
                )

    # The geo mapping is mirrored FOUR times (python, typescript, eight HCL locals, one CFN
    # Mappings block) and only the python copy is executed by the agents. Asserting the KEYS agree
    # is not enough: flipping `eu-west-1` to `us` in the CFN mapping is both a residency lie and a
    # live breakage, because the EU Lambda's role would then be granted only the `us.` profile
    # while inference.py invokes the `eu.` one, which is AccessDenied and degrades every run to
    # un-reviewed findings. So compare by VALUE, against the python copy as the source of truth.
    inference_py = (
        repo_root / "shared" / "opsybots_agents" / "src" / "opsybots_agents" / "inference.py"
    )
    # ABSENT is not the same as UNPARSEABLE, and conflating them was a real bug: a tree with no
    # resolver has no source of truth for the mirrors to agree with, so there is nothing to check
    # and skipping is correct (the same shape as Checks 1b and 2 skipping an absent dashboard
    # tree). A resolver that EXISTS but whose table this cannot read is a different thing
    # entirely, and must fail loudly, or a rename quietly disables every assertion below.
    truth = _python_region_to_geo(inference_py.read_text()) if inference_py.exists() else None
    if truth is None and inference_py.exists():
        errors.append(
            "shared/opsybots_agents/src/opsybots_agents/inference.py exists but REGION_TO_GEO "
            "could not be parsed from it, so the geo-mirror assertions below could not run; "
            "update this check rather than leaving it silently disabled"
        )
    elif truth is not None:
        # TypeScript mirror. Skipped when the dashboard tree is absent, like Checks 1b and 2.
        narrative_ts = repo_root / "tools" / "dashboard" / "lib" / "brief-narrative.ts"
        if narrative_ts.exists():
            mirror = _ts_region_to_geo(narrative_ts.read_text())
            if mirror is None:
                errors.append(
                    "could not parse REGION_TO_GEO from tools/dashboard/lib/brief-narrative.ts; "
                    "update this check rather than leaving it silently disabled"
                )
            else:
                errors += _geo_diff(truth, mirror, "tools/dashboard/lib/brief-narrative.ts")

        # Every launch region must have a geo, or a customer picks a home region whose first
        # inference call raises UnsupportedRegionError. Asserted against the MANIFEST rather
        # than against the dashboard's constant, because homeRegions is now the authority and
        # Check 15g below is what makes the dashboard agree with it. Checking the derived copy
        # would leave the authority itself unguarded.
        for r in sorted(set(m.home_regions) - set(truth)):
            errors.append(
                f"agents.manifest.json homeRegions offers {r}, which REGION_TO_GEO does not map "
                "to a geography; inference there raises UnsupportedRegionError"
            )

        # Eight HCL mirrors, one per Bedrock agent stack. Each is a FULL copy of the python map.
        for tf in sorted((repo_root / "terraform").glob("*/main.tf")):
            if "region_to_geo" not in tf.read_text():
                continue
            mirror = _hcl_region_to_geo(tf.read_text())
            rel = tf.relative_to(repo_root)
            if mirror is None:
                errors.append(
                    f"could not parse region_to_geo from {rel}; update this check rather than "
                    "leaving it silently disabled"
                )
            else:
                errors += _geo_diff(truth, mirror, str(rel))

        # The CFN mapping is a deliberate SUBSET (launch regions only), so only the entries it
        # does carry are compared, and each must agree with the python map.
        cfn_geo = _cfn_region_to_geo(cfn)
        if cfn:
            if not cfn_geo:
                errors.append(
                    "could not parse the RegionToGeo Mappings block from the onboarding template; "
                    "update this check rather than leaving it silently disabled"
                )
            for region, geo in sorted(cfn_geo.items()):
                if region not in truth:
                    errors.append(
                        f"CFN RegionToGeo maps {region}, which REGION_TO_GEO does not; the stack "
                        "would grant a profile inference.py refuses to invoke"
                    )
                elif truth[region] != geo:
                    errors.append(
                        f"CFN RegionToGeo says {region} -> {geo}, REGION_TO_GEO says "
                        f"{truth[region]}; the Lambda role would be granted the {geo}. profile "
                        f"while inference.py invokes the {truth[region]}. one (AccessDenied, and "
                        "every run degrades to un-reviewed findings)"
                    )

    # Every launch region the template allows must have a geo, and ca-central-1 must not be
    # offered at all: its only geo is `us`, which routes out of Canada.
    launch = re.search(r"Fn::Contains:\s*\n\s*-\s*\[([^\]]*)\]", cfn)
    if launch:
        geo_block = cfn.split("RegionToGeo:", 1)[-1][:2000]
        for r in [x.strip() for x in launch.group(1).split(",") if x.strip()]:
            if r == "ca-central-1":
                errors.append(
                    "CFN SupportedLaunchRegion offers ca-central-1, whose only geo profile "
                    "routes to the United States"
                )
            elif f"{r}:" not in geo_block:
                errors.append(f"CFN RegionToGeo mapping has no entry for launch region {r}")
    else:
        # A guard that cannot find what it guards must fail, not pass silently. Without this,
        # a reformatted or renamed Rules section makes the regex miss, and BOTH the
        # ca-central-1 ban and the RegionToGeo-coverage check above pass with zero errors while
        # doing nothing -- ca-central-1 could be reintroduced as a launch region and this file
        # would stay green.
        # Same absent-vs-unparseable distinction as the resolver above. A template that declares
        # no launch-region rule at all restricts nothing, so there is nothing here to guard. A
        # template that NAMES the rule but whose region list this cannot read is a reformat or a
        # rename, and that must fail rather than silently disable the ca-central-1 ban.
        # Residual, accepted: deleting the rule outright skips instead of failing. That also
        # deletes the launch restriction itself, which is not a quiet change.
        if "SupportedLaunchRegion" in cfn:
            errors.append(
                "CFN names SupportedLaunchRegion but its region list could not be parsed, so the "
                "launch-region guards below could not run; if that Rules section was reformatted, "
                "update this check rather than leaving it silently disabled"
            )

    # Check 15g: agents.manifest.json homeRegions is the AUTHORITY for the launch-region set.
    # Four artefacts have to agree with it, and before this they agreed only by hand. Each
    # mismatch below is a real customer-visible failure, not a tidiness issue:
    #   - CFN SupportedLaunchRegion: a region the template refuses but the dashboard offers gives
    #     the customer a stack that will not launch;
    #   - CFN RegionToGeo: a launch region with no geo entry makes !FindInMap fail at deploy;
    #   - the dashboard's generated list: offering a region whose bucket has no template is a 404;
    #   - terraform/artifacts: a home region with no bucket makes release.yml's preflight refuse the
    #     release (R2a: it cannot read that region's releases/index.json), so nothing is built,
    #     signed or published until the bucket exists.
    # Every assertion SKIPS on an absent artefact and FAILS on an unreadable one, the same
    # absent-vs-unparseable distinction the resolver above draws.
    home = list(m.home_regions)

    if launch:
        declared = [x.strip() for x in launch.group(1).split(",") if x.strip()]
        if sorted(declared) != sorted(home):
            errors.append(
                f"CFN SupportedLaunchRegion {sorted(declared)} != manifest homeRegions "
                f"{sorted(home)}; agents.manifest.json is the authority"
            )
    # The unparseable case is already an error from the launch-region guard above.

    # Guarded on the block EXISTING: the check-agents test fixture builds a minimal template with
    # no Mappings at all, and a template that declares no RegionToGeo is caught by the geo-mirror
    # assertions further up rather than here.
    if "RegionToGeo:" in cfn:
        geo_block = cfn.split("RegionToGeo:", 1)[-1][:2000]
        for r in home:
            if f"{r}:" not in geo_block:
                errors.append(
                    f"CFN RegionToGeo has no entry for home region {r}; !FindInMap fails at "
                    "deploy and the stack never creates"
                )

    artifacts_tf = repo_root / "terraform" / "artifacts" / "main.tf"
    if artifacts_tf.exists():
        tf_src = re.sub(r"(?m)#.*$", "", artifacts_tf.read_text())
        for r in home:
            if f'"${{var.artifacts_prefix}}-{r}"' not in tf_src:
                errors.append(
                    f"terraform/artifacts declares no bucket for home region {r}; "
                    "release.yml's preflight refuses every release (R2a) until that region's "
                    "bucket and releases/index.json exist"
                )

    # The dashboard must DERIVE its list rather than declare one. Without this, someone can
    # reintroduce a hand-written array, every assertion above keeps passing, and the UI offers a
    # region whose template bucket does not exist. Outside the REGION_TO_GEO block on purpose:
    # this is an authority question, not a geo-mirror one, so it must hold even in a tree with
    # no resolver to compare against.
    launch_ts = repo_root / "tools" / "dashboard" / "lib" / "onboarding" / "launch-url.ts"
    if launch_ts.exists():
        launch_src = launch_ts.read_text()
        if _supported_home_regions(launch_src) is not None:
            errors.append(
                f"{launch_ts.relative_to(repo_root)} declares SUPPORTED_HOME_REGIONS as a "
                "literal; it must re-export GENERATED_HOME_REGIONS so agents.manifest.json "
                "stays the single source of truth"
            )
        elif "GENERATED_HOME_REGIONS" not in launch_src:
            errors.append(
                f"{launch_ts.relative_to(repo_root)} neither declares SUPPORTED_HOME_REGIONS "
                "nor references GENERATED_HOME_REGIONS; update this check rather than "
                "leaving it silently disabled"
            )

    # The release workflow must DERIVE its region set too: it decides where artifacts actually
    # land, and a workflow-level literal once silently overrode the manifest (agents-publish.yml's
    # ARTIFACT_REGIONS, #407), which would have published to three buckets while the dashboard
    # offered six regions. release.yml takes its regions from preflight's output, which reads
    # homeRegions (customer-edition release engineering spec 4.14). Absent in the public export,
    # so skip rather than fail when it is not there.
    # YAML comments are stripped first, so a comment naming preflight's output satisfies neither arm.
    # The pattern reads the whole file, not the publish job alone: a region list written out in
    # another job is a known limit of this check.
    release_wf = repo_root / ".github" / "workflows" / "release.yml"
    if release_wf.exists():
        wf = re.sub(r"(?m)(^|\s)#.*$", r"\1", release_wf.read_text())
        if re.search(r"(?m)^\s*(region|regions|ARTIFACT_REGIONS):\s*\[?\s*[\"']?[a-z]{2}-[a-z]+-\d", wf):
            errors.append(
                "release.yml hardcodes a home region list; it must take preflight's regions output, "
                "which reads agents.manifest.json homeRegions"
            )
        elif "needs.preflight.outputs.regions" not in wf:
            errors.append(
                "release.yml does not take preflight's regions output (needs.preflight.outputs.regions), "
                "which reads agents.manifest.json homeRegions; regions from anywhere else (a YAML block "
                "list included, which this check does not read as a hardcoded list) can publish to fewer "
                "buckets than the dashboard offers"
            )

    # Every template in signedTemplates carries the signing-profile placeholder for exactly the home
    # regions, and no other template carries the mapping (spec 4.5). The release refuses both at
    # publish; this fails the pull request instead, long before a release.
    for path in m.signed_templates:
        tpl = repo_root / path
        if not tpl.exists():
            errors.append(f"agents.manifest.json signedTemplates names {path}, which does not exist")
            continue
        placeholders = _signing_placeholders(tpl.read_text())
        if placeholders is None:
            errors.append(f"{path} is in signedTemplates but has no RegionToSigningProfile mapping")
            continue
        if sorted(placeholders) != sorted(home):
            errors.append(
                f"{path}'s RegionToSigningProfile regions {sorted(placeholders)} != manifest "
                f"homeRegions {sorted(home)}"
            )
        for region, arn in sorted(placeholders.items()):
            if arn != _signing_placeholder_arn(region):
                errors.append(f"{path}'s RegionToSigningProfile {region} is {arn}, not the placeholder")
    for tpl in sorted((repo_root / "cloudformation").glob("*.yaml")):
        rel = tpl.relative_to(repo_root).as_posix()
        text = tpl.read_text()
        mapping = _signing_placeholders(text)
        if rel not in m.signed_templates and mapping is not None:
            errors.append(f"{rel} carries RegionToSigningProfile but is not in agents.manifest.json signedTemplates")
        # As render.py counts them: a second header (a trailing comment included) is refused at publish.
        headers = len(SIGNING_MAPPING_HEADER.findall(text))
        if headers > 1:
            errors.append(f"{rel} has {headers} RegionToSigningProfile headers; a template carries one mapping")
        # render.py refuses any rendered output still holding the placeholder account, so one outside
        # the mapping's own entries (a comment, a Description, a default) fails the release; fail here.
        stray_zeros = text.count(PLACEHOLDER_ACCOUNT) - sum(v.count(PLACEHOLDER_ACCOUNT) for v in (mapping or {}).values())
        if stray_zeros > 0:
            errors.append(
                f"{rel} carries the placeholder account {PLACEHOLDER_ACCOUNT} outside RegionToSigningProfile "
                f"({stray_zeros}); the release's render refuses a template that still holds it"
            )
        # A Signer ARN anywhere but the mapping's own entries (a parameter default, a condition, a
        # comment) reaches customers unrendered: publish's render refuses the template, and this fails
        # the pull request first. Name a signing profile by parameter, without the literal prefix.
        stray = text.count("arn:aws:signer:") - sum(v.count("arn:aws:signer:") for v in (mapping or {}).values())
        if stray > 0:
            errors.append(
                f"{rel} carries a Signer ARN outside RegionToSigningProfile ({stray}); name a signing "
                "profile by parameter, without the literal arn:aws:signer: prefix"
            )

    # The release signing stack has one provider per home region (spec 4.3). A private stack, absent
    # from the public export, so skip rather than fail when it is not there.
    signing_providers = repo_root / "terraform" / "release-signing" / "providers.tf"
    if signing_providers.exists():
        declared = sorted(set(_aws_provider_regions(signing_providers.read_text())))
        if declared != sorted(home):
            errors.append(
                f"terraform/release-signing's provider regions {declared} != manifest homeRegions "
                f"{sorted(home)}; each home region needs its own release profile"
            )

    # Skipped when the dashboard tree is absent (a partial checkout), like Checks 1b and 2.
    gen_ts = repo_root / "tools" / "dashboard" / "lib" / "agents.generated.ts"
    if gen_ts.exists():
        generated = _generated_home_regions(gen_ts.read_text())
        if generated is None:
            errors.append(
                "could not parse GENERATED_HOME_REGIONS from "
                f"{gen_ts.relative_to(repo_root)}; run make sync-agents, or update this check "
                "rather than leaving it silently disabled"
            )
        elif sorted(generated) != sorted(home):
            errors.append(
                f"agents.generated.ts is stale: home regions {sorted(generated)} != manifest "
                f"{sorted(home)}; run make sync-agents"
            )

    # STACK_PARAM_NAMES must name EVERY parameter the template declares. All three generated CLIs
    # (upgrade, reconfigure, disconnect) build an explicit --parameters list from that constant, and
    # CloudFormation resolves an OMITTED parameter to its DEFAULT rather than to its previous value,
    # so a name missing here silently reverts that setting on the customer's next stack update.
    # ModelTier shipped in the template and was missed in the constant, which would have reverted an
    # `economy` customer to `balanced`. Order is not asserted: the constant spreads DEPLOY_PARAMS in
    # manifest order while the template groups them its own way, and only the SET is load-bearing.
    # Skipped when the dashboard tree is absent, like Checks 1b and 2 (a partial checkout).
    update_url = repo_root / "tools" / "dashboard" / "lib" / "onboarding" / "update-url.ts"
    if update_url.exists() and cfn:
        declared = _cfn_parameter_names(cfn)
        listed = _stack_param_literals(update_url.read_text())
        if not declared:
            errors.append(
                "could not parse any parameter names from the onboarding template's Parameters: "
                "block - check_agents.py's regex may be stale"
            )
        elif listed is None:
            errors.append(
                f"could not find STACK_PARAM_NAMES in {update_url.relative_to(repo_root)}, so "
                "the parameter-drift guard could not run; update this check rather than leaving "
                "it silently disabled"
            )
        else:
            # The constant spreads DEPLOY_PARAMS, which is generated from the manifest (Check 2
            # keeps that file current), so the Deploy* names are not literals in the block.
            listed = listed | {a.cfn_param for a in m.agents}
            for missing in sorted(declared - listed):
                errors.append(
                    f"CFN parameter {missing} is not in STACK_PARAM_NAMES "
                    f"({update_url.relative_to(repo_root)}); an update-stack that omits it "
                    "resets it to the template DEFAULT, not its previous value"
                )
            for orphan in sorted(listed - declared):
                errors.append(
                    f"STACK_PARAM_NAMES lists {orphan}, which the onboarding template does not "
                    "declare; update-stack would reject it"
                )

    # Check 16: a finding graded on a PHI or compliance signal must RECORD that signal (#449).
    #
    # No run stores a draft severity and findings are immutable output, so `evidence.raw` is the
    # only record of why a finding got its grade. Where the deciding input is missing, the stored
    # finding is permanently unanalysable, and worse, a corpus sweep comparing consecutive runs
    # reports "identical input" exactly when the unrecorded value is the thing that moved. That is
    # the trap #393's method section names and #390 fixed for threat-scanner's roll-ups.
    #
    # Scoped to the PHI/compliance signal because that is what the full audit of all 102
    # computed-severity call sites found still open. Everything else already covers itself:
    # dollar-graded findings record the graded figure as their impact, rubric-graded ones grade on
    # a count `resource.ids` and `total_count` preserve, iam-auditor stores `_severity` on each
    # group member, and threat-scanner writes the AWS severity it inherited onto the ceiling.
    #
    # Deliberately coarse: it asks whether the FUNCTION building the finding records a phi- or
    # compliance-named key anywhere, not whether that key sits on the exact dict the evidence
    # points at. Tracing the second would mean following list appends and dict spreads through
    # arbitrary code. This direction trades false negatives for near-zero false positives, which
    # is the right way round for a gate: it cannot block a correct change, and it does catch the
    # shape that actually shipped, where no phi key existed anywhere in the builder.
    SIGNAL_RE = re.compile(r"phi|compliance", re.I)
    for a in m.agents:
        src_dir = repo_root / "agents" / a.id / "src"
        if not src_dir.is_dir():
            continue
        for py in sorted(src_dir.glob("**/*.py")):
            if "test" in py.parts:
                continue
            rel = py.relative_to(repo_root).as_posix()
            tree = ast.parse(py.read_text())
            for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
                if fn.name in {"_candidate", "candidate"}:
                    continue  # the builder itself grades nothing
                assigns: dict[str, ast.expr] = {}
                for sub in ast.walk(fn):
                    if isinstance(sub, ast.Assign):
                        for t in sub.targets:
                            if isinstance(t, ast.Name):
                                assigns.setdefault(t.id, sub.value)
                    elif (
                        isinstance(sub, ast.AnnAssign)
                        and isinstance(sub.target, ast.Name)
                        and sub.value is not None
                    ):
                        # `sev: Severity = ...`. Missing this is how the first pass of the audit
                        # mistook six resolved expressions for bare names.
                        assigns.setdefault(sub.target.id, sub.value)
                # Every string literal used as a dict key anywhere in this function, whether
                # written in a dict display or assigned into one afterwards. Both shapes ship:
                # `{"phi_adjacent": hit}` and `d["phi_adjacent"] = hit`, and reading only the
                # first reports a violation against code that records the signal correctly.
                recorded: set[str] = set()
                for d in ast.walk(fn):
                    if isinstance(d, ast.Dict):
                        recorded |= {
                            k.value
                            for k in d.keys
                            if isinstance(k, ast.Constant) and isinstance(k.value, str)
                        }
                    elif isinstance(d, ast.Subscript) and isinstance(d.slice, ast.Constant):
                        if isinstance(d.slice.value, str):
                            recorded.add(d.slice.value)
                records_signal = any(SIGNAL_RE.search(k) for k in recorded)
                for sub in ast.walk(fn):
                    if not isinstance(sub, ast.Call):
                        continue
                    kw = {k.arg: k.value for k in sub.keywords if k.arg}
                    if "finding_id" not in kw:
                        continue
                    sev = kw.get("severity_str") or kw.get("severity")
                    for _ in range(6):
                        if isinstance(sev, ast.Name) and sev.id in assigns:
                            sev = assigns[sev.id]
                        else:
                            break
                    if sev is None or isinstance(sev, ast.Constant):
                        continue
                    if not SIGNAL_RE.search(ast.unparse(sev)):
                        continue
                    if records_signal:
                        continue
                    fid = kw["finding_id"]
                    name = fid.value if isinstance(fid, ast.Constant) else ast.unparse(fid)
                    errors.append(
                        f"check 16: {rel} line {sub.lineno} grades {name} on a PHI/compliance "
                        f"signal ({ast.unparse(sev)[:60]}) but records no phi/compliance key in "
                        "its evidence. A stored finding is the only record of why it got its "
                        "grade; without the signal, that grade cannot be audited or re-measured."
                    )

    # Check 17: a handler must constrain the event-derived values it logs (#464, CWE-117).
    #
    # `region` and `environment` come from the invocation payload, so any principal holding
    # lambda:InvokeFunction in the scanned account controls them. Unvalidated, a CRLF payload
    # forges records in the customer's own log group, and this is a Lambda WE installed in a
    # customer account to grade their security posture.
    #
    # Structural because Inspector is not a usable inventory of the pattern: it flagged eight of
    # the nine handlers and skipped drift-watcher, whose deployed artifact was byte-identical to
    # HEAD and carried the same line. Nine agents repeat these two lines verbatim, so the guard
    # is what keeps a tenth from reintroducing them.
    for py in sorted((repo_root / "agents").glob("*/src/*/lambda_handler.py")):
        # Comments stripped for the same reason as Check 7: a comment naming the validator must
        # not satisfy the grep.
        body = re.sub(r"(?m)#.*$", "", py.read_text())
        rel = py.relative_to(repo_root)
        for field, validator in (("region", "clean_region"), ("environment", "clean_environment")):
            if f'event.get("{field}")' in body and f"{validator}(" not in body:
                errors.append(
                    f"check 17: {rel} reads event-derived '{field}' without {validator}(). "
                    "It reaches a log record, so an invoker can forge log lines in the "
                    f"customer's own log group. Use opsybots_agents.event_input.{validator}."
                )

    # Check 18: BOTH deploy tracks must prune never-imported dependencies (#463).
    #
    # The two tracks resolve from the same lock since #254, but they are still BUILT by different
    # code: the container image by each agent's Dockerfile, the customer zip by
    # build_artifacts.py. A prune added to one and not the other ships `mcp` to every customer
    # while the image looks clean, which is the #254 failure mode with a new coat of paint.
    # Neither half is optional, including drift-watcher's, where the prune is a no-op today only
    # because it declares no strands-agents and could stop being one the moment it does.
    for df in sorted((repo_root / "agents").glob("*/Dockerfile")):
        if "prune_unused.py" not in df.read_text():
            errors.append(
                f"check 18: {df.relative_to(repo_root)} does not run prune_unused.py, so the "
                f"container image for {df.parent.name} keeps dependencies the customer zip drops"
            )
    builder = repo_root / "tools" / "build-artifacts" / "build_artifacts.py"
    if builder.exists() and "prune(" not in re.sub(r"(?m)#.*$", "", builder.read_text()):
        errors.append(
            "check 18: tools/build-artifacts/build_artifacts.py does not call prune(), so the "
            "customer zip keeps dependencies the container image drops"
        )

    # Check 19: the practice catalog and the runners' actual plans agree, in BOTH directions.
    #
    # Direction 1 stops the catalog naming a check nothing runs. Direction 2 is the one that
    # matters and the one that would be easy to omit: without it a newly added scanner check
    # silently never appears on the checklist, and the failure is invisible because the page
    # still looks complete. Same shape as private-paths.txt and its siblings: a hand-maintained
    # list is only trustworthy while something fails when it drifts.
    uncatalogued: dict[str, str] | None = None
    if practices_catalog_error is not None:
        # Check 2c (above) already reported this whenever the dashboard tree is present
        # (pr_path exists). When it is not - a partial checkout, or a tree the dashboard is not
        # in, while tools/manifest is present unconditionally with no such excuse - Check
        # 2c never runs, and this is the only place the failure is ever surfaced.
        if not pr_path.exists():
            errors.append(
                f"tools/manifest/practices.json could not be read: {practices_catalog_error}"
            )
    else:
        try:
            uncatalogued = load_uncatalogued(repo_root / "tools" / "manifest" / "uncatalogued.txt")
        except (ValueError, OSError) as e:
            errors.append(f"tools/manifest/uncatalogued.txt could not be read: {e}")
            uncatalogued = None

    if practices_catalog_error is None and uncatalogued is not None:
        practices = practices_catalog
        plan_names: dict[str, set[str]] = {}
        for a in m.agents:
            runner_py = repo_root / "agents" / a.id / "src" / a.package / "runner.py"
            if not runner_py.exists():
                continue
            tree = ast.parse(runner_py.read_text())
            # Skip only when the module contains NO PlannedScan call at all - drift-watcher, which
            # diffs an inventory snapshot rather than running named checks. Skipping on the
            # NARROWER "no function literally named _build_plan" test (the original shape of this
            # guard) silently dropped any agent that assembled its plan under a different name:
            # that agent would never be checked against the catalog in either direction, and the
            # gap would look exactly like a clean pass.
            total_calls = plan_call_count(tree)
            if total_calls == 0:
                continue
            names = plan_check_names(tree)
            if not names:
                errors.append(
                    f"agent {a.id}: runner.py contains PlannedScan calls, but none of them has a"
                    " literal name. Either the plan uses a shape plan_check_names() does not"
                    " know, or every name is computed. Both make the catalog unverifiable."
                )
            elif (literal_calls := plan_literal_name_count(tree)) != total_calls:
                # Some names are literal (caught below by the usual direction-2 comparison) and
                # at least one is not. A computed name cannot be catalogued and, left uncounted,
                # would otherwise vanish here with NO error at all - the exact silent-drift
                # failure this whole check exists to prevent.
                #
                # Counted per CALL, never len(names): `names` is a set of distinct names, so two
                # PlannedScan calls sharing one literal name would report a computed name that
                # does not exist.
                errors.append(
                    f"agent {a.id}: runner.py declares {total_calls} PlannedScan calls but only"
                    f" {literal_calls} have a literal name. A computed check name cannot be"
                    " catalogued, so it would otherwise reach nobody's attention."
                )
            plan_names[a.id] = names

        for p in practices:
            for c in p.checks:
                if c.agent not in plan_names:
                    errors.append(
                        f"practice '{p.id}' names agent '{c.agent}', which has no readable scan plan"
                    )
                elif c.check not in plan_names[c.agent]:
                    errors.append(
                        f"practice '{p.id}' names check '{c.agent}:{c.check}',"
                        " which is not in that agent's _build_plan"
                    )

        catalogued = {(c.agent, c.check) for p in practices for c in p.checks}
        for agent_id, names in sorted(plan_names.items()):
            for name in sorted(names):
                if (agent_id, name) in catalogued:
                    continue
                if f"{agent_id}:{name}" in uncatalogued:
                    continue
                errors.append(
                    f"check '{agent_id}:{name}' is not in practices.json and not written off in"
                    " uncatalogued.txt - add a practice for it, or a line saying why it has none"
                )

        for key in sorted(uncatalogued):
            agent_id, _, name = key.partition(":")
            if (agent_id, name) in catalogued:
                errors.append(f"uncatalogued.txt lists '{key}', which practices.json also catalogues")
            elif agent_id in plan_names and name not in plan_names[agent_id]:
                errors.append(f"uncatalogued.txt entry '{key}' suppresses nothing - delete it")
            elif agent_id not in plan_names:
                errors.append(f"uncatalogued.txt entry '{key}' names an agent with no scan plan")

    # Check 20: a finding_id must not carry a customer resource identifier (#497).
    #
    # The dashboard, the support-request flow and the published Privacy Policy all treat a
    # finding_id as a pointer to a CHECK. Enforced structurally, in the spirit of Check 7, because
    # the property is invisible from the TypeScript side: only reading the Python shows it.
    #
    # Classification is per TEMPLATE, not per variable name, and that is deliberate. Sunset's
    # `sun-elasticache-update-{name}` interpolates a variable called `name` that holds AWS's own
    # ServiceUpdateName, while three of its neighbours interpolate a `name` holding a cluster the
    # customer named. A name-based rule gets that backwards in both directions.
    seen_templates: set[str] = set()
    agents_with_sites: set[str] = set()
    agents_src = repo_root / "agents"
    if agents_src.exists():
        for py in sorted(agents_src.glob("*/src/**/*.py")):
            if "test" in py.parts:
                continue
            rel = py.relative_to(repo_root)
            try:
                tree = ast.parse(py.read_text())
            except SyntaxError as e:
                errors.append(f"check 20: could not parse {rel}: {e}")
                continue

            sites = _finding_id_sites(tree)
            if sites or "finding_id" in py.read_text():
                agents_with_sites.add(py.relative_to(agents_src).parts[0])

            for lineno, value in sites:
                node = value
                # An approved hasher digests every argument but the first, so the literal prefix
                # is the only part that reaches the id. Anything else built by a call is opaque
                # here, and an unapproved one must not become a way around this check.
                if isinstance(node, ast.Call) and not isinstance(node.func, ast.Attribute):
                    fname = node.func.id if isinstance(node.func, ast.Name) else "<expr>"
                    if fname not in _FINDING_ID_HASHERS:
                        errors.append(
                            f"check 20: {rel}:{lineno} builds finding_id with {fname}(...), which "
                            "is not a known id builder. Build it inline, or add the helper to "
                            "_FINDING_ID_HASHERS once it is confirmed to hash its inputs."
                        )
                        continue
                    if not node.args:
                        continue
                    node = node.args[0]
                    if isinstance(node, ast.Constant):
                        continue  # a literal prefix over a digest: nothing interpolated at all

                parsed = _finding_id_template(node)
                if parsed is None:
                    errors.append(
                        f"check 20: {rel}:{lineno} builds finding_id from an expression check 20 "
                        f"cannot read ({ast.unparse(node)[:60]}). Build it as an f-string literal, "
                        "so what reaches a customer's finding id stays reviewable."
                    )
                    continue

                template, exprs = parsed
                if not exprs or set(exprs) <= _FINDING_ID_SAFE_TOKENS:
                    continue

                seen_templates.add(template)
                verdict = _FINDING_ID_TEMPLATES.get(template)
                if verdict is None:
                    errors.append(
                        f"check 20: {rel}:{lineno} introduces an unclassified finding_id shape "
                        f"'{template}'. A finding_id is a pointer to a CHECK, not to a customer "
                        "resource: the dashboard, the support flow and the Privacy Policy all say "
                        "so. If every interpolation is an AWS-published or in-repo enum, add it to "
                        "_FINDING_ID_TEMPLATES as 'vocabulary' with the reason. If it carries a "
                        "customer identifier, do NOT add it: hash it with stable_id instead."
                    )

    # The reverse direction, the same way Check 9 guards its pagination exemptions: an entry that
    # no longer matches anything is either a rename that dodged review or dead weight that makes
    # the list look more considered than it is.
    # Scoped to agents that actually BUILD finding ids in this tree, mirroring how Check 9 guards
    # its pagination exemptions against a path that is not present. The synthetic fixtures these
    # checks run against stub an agent's package out entirely, and reporting every entry as stale
    # there would bury the checks that ran on what IS present. An agent whose scanners are all
    # gone reports nothing here, which is the safe direction: a false alarm on every partial
    # checkout would train the reader to ignore this check, which is what it exists to prevent.
    for template in sorted(set(_FINDING_ID_TEMPLATES) - seen_templates):
        owner = _FINDING_ID_TEMPLATES[template][1]
        if owner in agents_with_sites:
            errors.append(
                f"check 20: _FINDING_ID_TEMPLATES has an entry for '{template}', which {owner} "
                "does not build any more. Delete it, or fix the shape if it was renamed."
            )

    # Check 23: an environment variable an agent's code reads must be set on its function in the
    # template, unless env_contract.ENV_ABSENT_OK names it with a reason. v0.34.0 shipped
    # iam-auditor reading REGIONS for Access Analyzer with REGIONS set on neither deploy track:
    # the test monkeypatched it and `regions_from_env(default=...)` hid the gap, so a default in
    # code is deliberately NOT an exemption. agents-canary re-runs the same rule against the
    # DEPLOYED functions (env_contract.py verify), which catches the template conditions and
    # parameters this static read cannot evaluate.
    agent_reads = reads_by_agent(repo_root, [a.id for a in m.agents])
    for a in m.agents:
        base = a.cfn_param.removeprefix("Deploy")
        declared = _cfn_function_env_names(cfn, base)
        if declared is None:
            continue
        for name in sorted(agent_reads.get(a.id, set()) - set(ENV_ABSENT_OK) - declared):
            errors.append(
                f"check 23: agent {a.id} reads environment variable {name}, but CFN "
                f"{base}Function does not set it. Set it in the template, or add it to "
                "env_contract.ENV_ABSENT_OK with the reason an unset value is correct."
            )

    # Check 24: every IAM role can carry an operator's permissions boundary, and every
    # artifact-sourced function can load from an operator's bucket. A pre-release canary installs
    # this same template with both set, so a new role or agent function that skips either would
    # break that deploy on the merge that adds it.
    dash_path = repo_root / DASHBOARD_TEMPLATE
    templates = [("cloudformation/opsybots-onboarding.yaml", cfn)]
    if dash_path.exists():
        templates.append((DASHBOARD_TEMPLATE, dash_path.read_text()))
    for rel, text in templates:
        for logical_id, block in _cfn_resources_of_type(text, "AWS::IAM::Role"):
            if CFN_BOUNDARY_IF not in _strip_yaml_comments(block):
                errors.append(
                    f"check 24: {rel}: CFN role {logical_id} must carry `{CFN_BOUNDARY_IF}`, or a CI role "
                    "conditioned on the permissions boundary cannot manage it"
                )
        for logical_id, block in _cfn_resources_of_type(text, "AWS::Lambda::Function"):
            body = _strip_yaml_comments(block)
            if "S3Key:" in body and CFN_ARTIFACT_BUCKET_IF not in body:
                errors.append(
                    f"check 24: {rel}: CFN function {logical_id} loads an artifact but its S3Bucket is not "
                    f"`{CFN_ARTIFACT_BUCKET_IF}`, so a pre-release build cannot be deployed to it"
                )

    # Check 26: every IAM action an agent records as refused is granted by that agent's role.
    # A scanner that reports "not verified" for a refused read is only honest if the role it
    # runs under is meant to have that read: the action named in skip_if_refused / record_refusal
    # is the action the template should grant, so a typo or a never-granted action would make a
    # check read "not verified" forever on a perfectly configured account. Literal actions only;
    # a computed one is unreviewable, so it fails unless _REFUSAL_ACTION_EXEMPT names it.
    refusal_exemptions_used: set[tuple[str, str]] = set()
    refusal_files_seen: set[str] = set()
    if agents_src.exists():
        for py in sorted(agents_src.glob("*/src/**/*.py")):
            if "test" in py.parts:
                continue
            rel = py.relative_to(repo_root)
            agent_id = py.relative_to(agents_src).parts[0]
            try:
                tree = ast.parse(py.read_text())
            except SyntaxError as e:
                errors.append(f"check 26: could not parse {rel}: {e}")
                continue
            refusal_files_seen.add(rel.as_posix())
            role_block = _cfn_role_block(cfn, agent_id)
            granted = (
                {a.lower() for a in _iam_actions(_strip_yaml_comments(role_block))}
                if role_block is not None
                else None
            )
            for lineno, func, arg in _refusal_call_sites(tree):
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    if granted is None:
                        continue  # Check 3 reports the missing role
                    action = arg.value.lower()
                    if not any(fnmatch.fnmatchcase(action, g) for g in granted):
                        errors.append(
                            f"check 26: agent {agent_id}: {rel}:{lineno} records a refusal of "
                            f"{arg.value}, which the CFN {agent_id} role does not grant. Grant it "
                            "in the template (and terraform), or correct the action name."
                        )
                    continue
                key = (rel.as_posix(), func)
                if key in _REFUSAL_ACTION_EXEMPT:
                    refusal_exemptions_used.add(key)
                    continue
                shown = ast.unparse(arg)[:60] if arg is not None else "no action argument"
                errors.append(
                    f"check 26: agent {agent_id}: {rel}:{lineno} records a refusal with an action "
                    f"check 26 cannot read ({shown}). Pass a string literal, or add "
                    f"({rel.as_posix()!r}, {func!r}) to _REFUSAL_ACTION_EXEMPT with the reason."
                )
    # Agents ship whole, so an entry whose file is gone is stale like any other. Only a fixture
    # tree with no agents directory at all says nothing about the map.
    for key in sorted(set(_REFUSAL_ACTION_EXEMPT) - refusal_exemptions_used):
        if not agents_src.exists():
            break
        reason = (
            "no longer records a refusal with a non-literal action"
            if key[0] in refusal_files_seen
            else "does not exist in this tree"
        )
        errors.append(
            f"check 26: _REFUSAL_ACTION_EXEMPT has an entry for {key[1]} in {key[0]}, which "
            f"{reason}. Delete the entry."
        )

    # Check 27: no `except` clause that catches ClientError may swallow it (#903). A handler must
    # raise, or record the refusal through the same helpers Check 26 reads, or be listed in
    # _CLIENT_ERROR_HANDLER_EXEMPTIONS with the reason it is a deliberate answer. A swallowed access
    # denial wrote a `success` run with zero findings. Bare `except Exception:` is out of scope.
    swallow_used: set[tuple[str, str]] = set()
    swallow_files_seen: set[str] = set()
    swallow_roots = [*sorted(agents_src.glob("*/src")), repo_root / "shared" / "opsybots_agents" / "src"]
    for src_root in swallow_roots:
        if not src_root.is_dir():
            continue
        for py in sorted(src_root.rglob("*.py")):
            if "test" in py.parts:
                continue
            rel = py.relative_to(repo_root)
            try:
                tree = ast.parse(py.read_text())
            except SyntaxError as e:
                errors.append(f"check 27: could not parse {rel}: {e}")
                continue
            swallow_files_seen.add(rel.as_posix())
            for lineno, func in _swallowing_client_error_handlers(tree):
                key = (rel.as_posix(), func)
                if key in _CLIENT_ERROR_HANDLER_EXEMPTIONS:
                    swallow_used.add(key)
                    continue
                errors.append(
                    f"check 27: {rel}:{lineno} in {func}: an `except` that catches ClientError "
                    "neither raises nor records the refusal (skip_if_refused / record_refusal), so "
                    "an access denial would read as a pass. Re-raise what you do not answer, or add "
                    f"({rel.as_posix()!r}, {func!r}) to _CLIENT_ERROR_HANDLER_EXEMPTIONS with the reason."
                )
    for key in sorted(set(_CLIENT_ERROR_HANDLER_EXEMPTIONS) - swallow_used):
        if not agents_src.exists():
            break
        reason = (
            "no longer holds a ClientError handler that swallows it"
            if key[0] in swallow_files_seen
            else "does not exist in this tree"
        )
        errors.append(
            f"check 27: _CLIENT_ERROR_HANDLER_EXEMPTIONS has an entry for {key[1]} in {key[0]}, "
            f"which {reason}. Delete the entry."
        )

    return errors


# One (file, function) entry exempts every ClientError handler in that function. A handler that
# catches an alias (`except CE:` after `import ClientError as CE`) is invisible to Check 27, so
# write `ClientError`.
# Check 27 allowlist, keyed by (repo-relative file, enclosing function name) with the reason the
# handler is a deliberate answer. An entry that excuses nothing is reported as stale.
_CLIENT_ERROR_HANDLER_EXEMPTIONS: dict[tuple[str, str], str] = {}


def _catches_client_error(type_node: ast.expr | None) -> bool:
    """True when an except clause's type is ClientError, bare name or attribute, alone or in a tuple."""
    if type_node is None:
        return False
    if isinstance(type_node, ast.Tuple):
        return any(_catches_client_error(e) for e in type_node.elts)
    if isinstance(type_node, ast.Name):
        return type_node.id == "ClientError"
    return isinstance(type_node, ast.Attribute) and type_node.attr == "ClientError"


def _handler_answers_refusal(handler: ast.ExceptHandler) -> bool:
    """A raise, or a refusal-recording call (Check 26's recogniser), anywhere in the handler body
    outside any nested function or class definition."""
    stack: list[ast.AST] = list(handler.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        if isinstance(node, ast.Raise):
            return True
        if isinstance(node, ast.Call) and _refusal_action_arg(node)[0]:
            return True
        stack.extend(ast.iter_child_nodes(node))
    return False


def _swallowing_client_error_handlers(tree: ast.AST) -> list[tuple[int, str]]:
    """(lineno, enclosing function name) of every ClientError handler that neither raises nor records."""
    found: list[tuple[int, str]] = []

    def walk(node: ast.AST, func: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                walk(child, child.name)
                continue
            if (
                isinstance(child, ast.ExceptHandler)
                and _catches_client_error(child.type)
                and not _handler_answers_refusal(child)
            ):
                found.append((child.lineno, func))
            walk(child, func)

    walk(tree, "<module>")
    return found


# Check 26 reads the action a scanner records as refused. A call whose action argument is not a
# string literal cannot be compared with the role, so it must be listed here, keyed by
# (repo-relative file, enclosing function name) with the reason it is safe. An entry that no longer
# excuses a call is reported as stale, on the same bargain _IAM_PARITY_EXEMPT makes.
_REFUSAL_ACTION_EXEMPT: dict[tuple[str, str], str] = {
    ("agents/iam-auditor/src/iam_auditor/scanners.py", "_require"): (
        "replays the actions _store_refusal stored during the prefetch, each a literal checked "
        "where it is written"
    ),
}

_REFUSAL_RECORDERS = {"skip_if_refused": 1, "record_refusal": 0}


def _refusal_action_arg(call: ast.Call) -> tuple[bool, ast.expr | None]:
    """(is_refusal_call, the action argument node or None when it is absent).

    The action is the second positional argument of skip_if_refused(err, action, ...), the first of
    record_refusal(action, ...) and of any helper whose name ends in `_refusal`, or `action=`.
    """
    fn = call.func
    name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else None
    if name is None:
        return False, None
    if name in _REFUSAL_RECORDERS:
        index = _REFUSAL_RECORDERS[name]
    elif name.endswith("_refusal"):
        index = 0
    else:
        return False, None
    for kw in call.keywords:
        if kw.arg == "action":
            return True, kw.value
    return True, call.args[index] if len(call.args) > index else None


def _refusal_call_sites(tree: ast.AST) -> list[tuple[int, str, ast.expr | None]]:
    """(lineno, enclosing function name, action argument) for every refusal-recording call."""
    sites: list[tuple[int, str, ast.expr | None]] = []

    def walk(node: ast.AST, func: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                walk(child, child.name)
                continue
            if isinstance(child, ast.Call):
                is_refusal, arg = _refusal_action_arg(child)
                if is_refusal:
                    sites.append((child.lineno, func, arg))
            walk(child, func)

    walk(tree, "<module>")
    return sites


def _cfn_parameter_names(cfn: str) -> set[str]:
    """Top-level keys of the template's `Parameters:` block."""
    block = re.search(r"(?ms)^Parameters:\n(.*?)(?=^\S)", cfn)
    if block is None:
        return set()
    return set(re.findall(r"(?m)^  ([A-Za-z][A-Za-z0-9]*):$", block.group(1)))


def _stack_param_literals(ts: str) -> set[str] | None:
    """String literals inside STACK_PARAM_NAMES, or None if the array could not be found.

    The `...DEPLOY_PARAMS` spread is deliberately not resolved here; the caller adds the manifest's
    cfn_param values instead, which is what that generated constant holds.
    """
    block = re.search(r"(?s)export const STACK_PARAM_NAMES = \[(.*?)\n\] as const;", ts)
    if block is None:
        return None
    body = re.sub(r"(?m)//.*$", "", block.group(1))
    return set(re.findall(r'"([A-Za-z][A-Za-z0-9]*)"', body))


_SCAN_SKIP_DIRS = frozenset(
    {".venv", ".terraform", "node_modules", ".next", ".git", "__pycache__", "dist", "out"}
)


def _walk_sources(root: Path, suffixes: tuple[str, ...]):
    """Every source file under `root`, never descending into vendored or generated trees.

    os.walk rather than Path.glob so node_modules is PRUNED instead of enumerated and discarded:
    tools/dashboard is one of the scan roots and its dependency tree dwarfs the repo.
    """
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SCAN_SKIP_DIRS)
        for fn in sorted(filenames):
            if fn.endswith(suffixes):
                yield Path(dirpath) / fn


def _python_region_to_geo(src: str) -> dict[str, str] | None:
    """REGION_TO_GEO out of inference.py. The source of truth for every other copy."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None
    for node in tree.body:
        target = (
            node.target
            if isinstance(node, ast.AnnAssign)
            else (node.targets[0] if isinstance(node, ast.Assign) and node.targets else None)
        )
        if isinstance(target, ast.Name) and target.id == "REGION_TO_GEO":
            try:
                value = ast.literal_eval(node.value)
            except ValueError:
                return None
            return value if isinstance(value, dict) and value else None
    return None


def _ts_region_to_geo(src: str) -> dict[str, str] | None:
    block = re.search(r"(?s)REGION_TO_GEO: Record<string, string> = \{(.*?)\n\};", src)
    if block is None:
        return None
    pairs = re.findall(r'"([a-z0-9-]+)":\s*"([a-z]+)"', block.group(1))
    return dict(pairs) or None


def _hcl_region_to_geo(src: str) -> dict[str, str] | None:
    block = re.search(r"(?s)region_to_geo = \{(.*?)\n  \}", src)
    if block is None:
        return None
    pairs = re.findall(r'"([a-z0-9-]+)"\s*=\s*"([a-z]+)"', block.group(1))
    return dict(pairs) or None


def _cfn_region_to_geo(cfn: str) -> dict[str, str]:
    block = re.search(r"(?ms)^  RegionToGeo:\n(.*?)(?=^\S|\Z)", cfn)
    if block is None:
        return {}
    return dict(re.findall(r"(?m)^    ([a-z0-9-]+):\n      Geo: ([a-z]+)\s*$", block.group(1)))


def _generated_home_regions(src: str) -> list[str] | None:
    block = re.search(r"GENERATED_HOME_REGIONS = \[(.*?)\]", src, re.S)
    if block is None:
        return None
    return re.findall(r'"([a-z0-9-]+)"', block.group(1)) or None


def _supported_home_regions(src: str) -> list[str] | None:
    """The regions a HAND-WRITTEN SUPPORTED_HOME_REGIONS literal declares, or None if there is
    no literal. Since the manifest became the authority this is used as a NEGATIVE guard: a
    non-None result means someone reintroduced the hardcoded list this codegen replaced."""
    block = re.search(r"SUPPORTED_HOME_REGIONS = \[(.*?)\]", src, re.S)
    if block is None:
        return None
    return re.findall(r'"([a-z0-9-]+)"', block.group(1)) or None


def _geo_diff(truth: dict[str, str], mirror: dict[str, str], where: str) -> list[str]:
    """Value-level diff of a full mirror against the python map."""
    out = []
    for region in sorted(set(truth) | set(mirror)):
        want, got = truth.get(region), mirror.get(region)
        if want == got:
            continue
        if got is None:
            out.append(
                f"{where}: region_to_geo is missing {region} "
                f"(REGION_TO_GEO maps it to {want})"
            )
        elif want is None:
            out.append(f"{where}: region_to_geo maps {region}, which REGION_TO_GEO does not")
        else:
            out.append(
                f"{where}: {region} -> {got}, but REGION_TO_GEO says {want}; the two copies decide "
                "the IAM grant and the invoked profile respectively, so they cannot disagree"
            )
    return out


def _is_candidate_call(node: ast.Call) -> bool:
    """True for a `_candidate(...)` call, however it was imported."""
    func = node.func
    if isinstance(func, ast.Name):
        return func.id == "_candidate"
    return isinstance(func, ast.Attribute) and func.attr == "_candidate"


def _is_bedrock_model_call(node: ast.Call) -> bool:
    """True for a `BedrockModel(...)` call, however it was imported."""
    func = node.func
    if isinstance(func, ast.Name):
        return func.id == "BedrockModel"
    return isinstance(func, ast.Attribute) and func.attr == "BedrockModel"


def _is_with_ceiling_call(node: ast.expr | None) -> bool:
    """True for `<anything>.with_ceiling(...)`, which is the only sanctioned metadata shape."""
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "with_ceiling"
    )


def _finding_id_stem(node: ast.expr | None) -> str | None:
    """The finding TYPE a `finding_id=` expression names, or None if it names no literal.

    Three shapes, because the fleet uses three:

    - a literal, which is the type itself
    - an f-string, one type parameterised by region or resource, so the literal parts are the stem
    - `stable_id("<prefix>", ...)`, a family whose per-resource ids are hashed at runtime

    The third matters most. threat-scanner reaches its findings only through `stable_id`, so
    ignoring it dropped three families from the denominator and reported that agent at 100%.
    """
    if isinstance(node, ast.Constant):
        return str(node.value)
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value for v in node.values if isinstance(v, ast.Constant)).rstrip("-")
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "stable_id"
        and node.args
    ):
        return _finding_id_stem(node.args[0])
    return None


@dataclass(frozen=True)
class GoldenCoverage:
    """One agent's golden coverage: how many finding types it can emit, and how many are graded."""

    agent_id: str
    types: int
    cases: int
    #: Whether this agent's severities are mostly INHERITED from an AWS detector (GuardDuty,
    #: Security Hub, Inspector) and bounded by a ceiling, or derived by our own rubric. It is the
    #: sharper way to read the coverage column: a gap matters most where the grade is ours.
    aws_graded: bool

    @property
    def coverage(self) -> int:
        return round(100 * self.cases / self.types)


def golden_coverage(repo_root: Path) -> list[GoldenCoverage]:
    """Per-agent finding types vs golden cases, for agents that ship a fixture.

    Finding types are counted from `_candidate(finding_id=...)` call sites with `ast`, the way
    Checks 8 and 14 do, because a grep for a name has already been fooled in this repo by a
    comment that merely mentions it. An f-string id is ONE type parameterised by region or
    resource, so its interpolations collapse to a single stem; that stem is also what a golden
    expectation names, which is what makes the two sides comparable.
    """
    m: Manifest = load_manifest(repo_root / "agents.manifest.json")
    rows: list[GoldenCoverage] = []
    for a in m.agents:
        fixture = repo_root / "agents" / a.id / "tests" / "golden.json"
        if not fixture.exists():
            continue  # drift-watcher runs no LLM, so it has nothing for a golden set to grade
        types: set[str] = set()
        aws_severity_reads = 0
        for py in sorted((repo_root / "agents" / a.id / "src").glob("**/*.py")):
            if "test" in py.parts:
                continue
            text = py.read_text()
            # A translated AWS severity is a ceiling the model cannot exceed, so coverage of
            # these types measures less than coverage of a type we grade ourselves.
            aws_severity_reads += sum(
                text.count(n)
                for n in ("guardduty_severity", "securityhub_severity", "severityCounts")
            )
            # Any call passing a LITERAL finding_id, rather than `_candidate(...)` by name:
            # commitment-scanner's builder is `candidate(...)` with no underscore, and matching
            # the convention silently dropped that agent from the table entirely. A helper's own
            # pass-through (`Finding(finding_id=finding_id, ...)`) is a Name, not a literal, so
            # it contributes nothing and cannot double-count.
            for node in ast.walk(ast.parse(text)):
                if not isinstance(node, ast.Call):
                    continue
                fid = {k.arg: k.value for k in node.keywords if k.arg}.get("finding_id")
                stem = _finding_id_stem(fid)
                if stem:
                    types.add(stem)
        cases = len(json.loads(fixture.read_text())["expectations"])
        if types:
            rows.append(
                GoldenCoverage(
                    agent_id=a.id,
                    types=len(types),
                    cases=cases,
                    aws_graded=aws_severity_reads > 0,
                )
            )
    return rows


def render_golden_coverage(rows: list[GoldenCoverage]) -> str:
    """A table, sorted so the least-covered agent whose grade is OURS reads first."""
    order = sorted(rows, key=lambda r: (r.aws_graded, r.coverage))
    width = max((len(r.agent_id) for r in order), default=10)
    lines = [
        "golden coverage (finding types with a severity case; reported, not enforced):",
        f"  {'agent':<{width}}  {'types':>5} {'cases':>5} {'cov':>5}  severity source",
    ]
    for r in order:
        src = "AWS detector, ceiling-bounded" if r.aws_graded else "our rubric"
        lines.append(
            f"  {r.agent_id:<{width}}  {r.types:>5} {r.cases:>5} {r.coverage:>4}%  {src}"
        )
    t, c = sum(r.types for r in order), sum(r.cases for r in order)
    if t:
        lines.append(f"  {'FLEET':<{width}}  {t:>5} {c:>5} {round(100 * c / t):>4}%")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    online = "--online" in argv
    errors = run_checks(REPO, online=online)
    if errors:
        print("check-agents FAILED:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print(f"check-agents OK ({'online' if online else 'offline'})")
    print(render_golden_coverage(golden_coverage(REPO)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
