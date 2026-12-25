# SPDX-License-Identifier: Apache-2.0
"""Golden scenarios: golden-set candidates built from AWS API responses (#455).

A golden case grades the LLM's verdict on a candidate finding, and a candidate is the
deterministic output of scanner code over AWS API responses. So a new case starts from a
**scenario**: a JSON file of the responses an account would give, served to the agent's real
scanner code through real botocore clients whose HTTP call is short-circuited. The scanner
cannot tell the difference, and the candidate it produces is the one production would.

**The format.** One file per scenario; its name is the file stem (the `#` notes are not JSON)::

    {
      "account": "data-stores",            # the review set it joins
      "region": "us-east-1",               # the region its plan is built for
      "checks": ["rds_security_posture"],  # the plan entries to run
      "why": "What it models and why these values.",
      "responses": {"rds": {"describe_db_instances": {"response": {"DBInstances": []}}}}
    }

`responses` is keyed by boto3 service name, then by boto3 METHOD name, and holds an answer that
is exactly one of `response` (served for every call), `pages` (served in order), `error`
(`Code` and `Message`, raised the way botocore raises a service error) or `match` (a list of
entries, each `params` plus one of the other three; the first entry whose every `params` key
equals the call's API parameter wins). An agent's `_baseline.json` holds `why` and `responses`
only: a clean account's answers. A scenario's answer for an operation replaces the baseline's
answer for it entirely.

**Answers are the PARSED response**, the dict boto3 returns, whatever the wire protocol, so a
scenario reads like the AWS documentation's examples. A blob is written as text and served as
bytes; a timestamp is written as ISO-8601 and served as an aware `datetime`. A paginated
operation's answers are content only: the serving layer adds the paginator model's output token
to every page but the last, so a real paginator walks them, and when the model's `more_results`
is a top-level boolean (IAM `IsTruncated`, KMS `Truncated`) sets it on every answer the way AWS
does, true on every page but the last and false on the last page and on a `response`. An answer
that authors the token or that member itself is refused at load (in a `response`, served on
every call, a token would send a manual pagination loop round the same page). A `more_results`
nested in another member (CloudFront's `DistributionList.IsTruncated`) is content, left as
authored, and such an operation cannot be given `pages`.

**Validation is ours.** The answer reaches the caller the way `botocore.stub.Stubber` hands one
over, so botocore never parses (and so never checks) it. Every response is therefore checked at
load against its operation's output shape with `botocore.validate`, the call `Stubber` makes,
and a failure names the field and the botocore version: agent CI resolves the `boto3>=1.44.21`
floor, so a field newer than that passes locally and must fail loudly where it does not exist.

**Nothing is defaulted.** An operation the scenario does not answer raises `UnansweredOperation`
when it is CALLED (never when a client is built: a plan builds a dozen clients and a scenario
answers only what its checks call), and the call is recorded in `ScenarioSession.unanswered`
first (as is a request that gets past the serving layer to the network layer), so a scanner
that swallows the exception still fails the capture. It is deliberately not
a `ClientError`, which a scanner catches and carries on from: an empty answer is itself a
scenario (a clean account), so it must be written down, never defaulted. The reverse is checked
too: `ScenarioSession.unused()` names every scenario answer, `match` entry and page no call
asked for, because a reader takes that data as part of the scenario. Baseline answers are
exempt; a baseline serves many scenarios.

**No request leaves the process through a scenario's clients, or through boto3 during a
capture.** The scenario session's clients come from one private botocore session with dummy
credentials, and a `before-send` handler on every one of them refuses to send, so even a broken
serving path cannot reach AWS. While `capture` runs a scenario (its plan build and its scans),
every client or resource built through boto3 (`boto3.client`, `boto3.resource`, or the `client`
or `resource` of any `boto3.Session`) is refused the way an unanswered call is, recorded in
`ScenarioSession.unanswered` as `boto3.client("<service>")` or `boto3.resource("<service>")`,
because it would read the default credential chain and answer from a real account. A client
built straight from some other botocore session is not covered. The private session ignores the
caller's profile, config file and credentials file, and pins the two settings that would make
building a client or answering a call reach the network: `AWS_DEFAULTS_MODE` (whose `auto` asks
the instance metadata service for the region whenever a client is built) and `AWS_CSM_ENABLED`
(client-side monitoring, a UDP datagram per call). botocore's other `AWS_*` environment settings
still apply when a client is built, but an endpoint override, FIPS or retry settings shape only a
request that is never sent (an answer is served before the endpoint, where retries happen, is
reached); `AWS_DATA_PATH` can add or replace service models. A client serves by service name and
ignores the region it is asked for; the scenario's `region` is the region the plan is built for.

**Capture.** Each agent with scenarios has an adapter, `tests/golden_capture.py`, defining
`AGENT_ID`, `CLOCK_TARGETS` (dotted paths of zero-argument functions returning the current aware
`datetime`) and `plan_for(scenario, session)`, which builds the agent's runner plan the way its
runner does, from the session's clients. `capture` runs every scenario in
`tests/golden_scenarios/` on a fresh session over the baseline, with each clock target returning
`GOLDEN_EPOCH` for the whole scenario (plan build included), and runs only the plan entries the
scenario names, in plan order, through `run_scan`, so the findings carry the same `check:` and
`domain:` tags production gives them. A scenario fails the capture when a named check is not in
the plan, when a scan errored or was refused a read, when a call went unanswered (swallowed or
not), when one of its answers was never asked for, or when its checks found nothing; an account
fails when its scenarios span two regions, when two of them name one check, or when two of its
candidates share a `finding_id`. An account's candidates are its scenarios' findings in file name
order, under the scope `SYNTHETIC_ACCOUNT` in the scenarios' region, environment `prod`.

**The fixture and the check.** `python -m opsybots_agents.golden_scenarios capture <tests_dir>`
(`write_fixture`) rewrites the scenario-built accounts in `golden.json`: captured accounts first,
untouched and in their stored order, then one `scenarios` account per scenario account by name,
each keeping its stored expectations (a new one starts with none; expectations are written by
hand, from the rubric). It prints each candidate's draft, reachable set and signals, the inputs
an expectation is written from, then a to-do list: every stored expectation whose candidate is
gone (kept as it is, so the file will not load until it is renamed or removed), every account
that is gone with expectations (they go with it), and every candidate with no expectation. The
file is written either way, since the new candidates are what the expectations are written
from, and `capture` exits 1 until the list is empty. `check` (`stale_accounts`) captures again
in memory and names every scenario-built account whose scope or candidates differ from what
`golden.json` holds, compared as the JSON the fixture stores, so a datetime compares as its
ISO-8601 text.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import re
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache, partial
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest.mock import patch

import boto3.session
import botocore
import botocore.session
from botocore.awsrequest import AWSResponse
from botocore.client import BaseClient
from botocore.exceptions import DataNotFoundError, ParamValidationError
from botocore.model import OperationModel, Shape
from botocore.utils import parse_to_aware_datetime
from botocore.validate import validate_parameters
from pydantic import BaseModel

from .golden import CAPTURED, load_fixture, reachable_severities
from .output_contract import SIGNAL_BUMPS
from .scanning import run_scan
from .schema import Finding, Scope
from .severity import RANK

SYNTHETIC_ACCOUNT = "111122223333"
GOLDEN_EPOCH = datetime(2026, 12, 1, tzinfo=UTC)

_SCENARIO_FIELDS = ("account", "region", "checks", "why", "responses")
_BASELINE_FIELDS = ("why", "responses")
_KINDS = ("response", "pages", "error")  # what a `match` entry may hold besides `params`
_PAGE_TOKEN = "golden-page-{}"
# Only the tokens this layer issues: page 0 is asked for with no token, and no leading zero.
_PAGE_TOKEN_RE = re.compile(r"golden-page-([1-9]\d*)")

# Where an agent keeps its golden data, relative to its tests directory.
_ADAPTER_FILE = "golden_capture.py"
_SCENARIOS_DIR = "golden_scenarios"
_BASELINE_FILE = "_baseline.json"
_FIXTURE_FILE = "golden.json"
_ADAPTER_NAMES = ("AGENT_ID", "CLOCK_TARGETS", "plan_for")
_USAGE = "usage: python -m opsybots_agents.golden_scenarios capture|check <tests_dir>"

# The request-context key the caller's API parameters ride under, from `before-parameter-build`
# (which sees them as the caller passed them) to `before-call` (which sees only the serialized
# request).
_PARAMS = "golden_scenarios_params"
_PARAMS_ID = "golden-scenarios-params"
_SERVE_ID = "golden-scenarios-serve"
_REFUSE_SEND_ID = "golden-scenarios-refuse-send"

Responses = dict[str, dict[str, dict]]


class ScenarioError(ValueError):
    """A scenario, or a capture, that cannot be trusted."""


class UnansweredOperation(Exception):
    """A call the scenario does not answer.

    Deliberately NOT a `ClientError` or `BotoCoreError`, so a scanner's `except ClientError`
    does not catch it and turn a missing answer into a clean account.
    """


@dataclass(frozen=True)
class Scenario:
    name: str
    account: str
    region: str
    checks: tuple[str, ...]
    why: str
    responses: Responses


def load_scenario(path: Path) -> Scenario:
    """Read and validate one scenario file; refuses anything it cannot serve faithfully."""
    path = Path(path)
    doc = _read(path, _SCENARIO_FIELDS)
    for field in ("account", "region", "why"):
        if not isinstance(doc[field], str) or not doc[field]:
            raise ScenarioError(f"{path}: {field!r} must be a non-empty string")
    checks = doc["checks"]
    if not isinstance(checks, list) or not checks or not all(isinstance(c, str) for c in checks):
        raise ScenarioError(f"{path}: 'checks' must be a non-empty list of check names")
    _check_responses(path.stem, doc["responses"])
    return Scenario(
        name=path.stem,
        account=doc["account"],
        region=doc["region"],
        checks=tuple(checks),
        why=doc["why"],
        responses=doc["responses"],
    )


def load_baseline(path: Path) -> Responses:
    """Read and validate an agent's `_baseline.json`; returns its `responses`."""
    path = Path(path)
    doc = _read(path, _BASELINE_FIELDS)
    if not isinstance(doc["why"], str) or not doc["why"]:
        raise ScenarioError(f"{path}: 'why' must be a non-empty string")
    _check_responses(path.stem, doc["responses"])
    return doc["responses"]


class ScenarioSession:
    """Stands in for a `boto3.Session`: `client(name)` returns a real botocore client for that
    service whose every call is answered from the scenario (then the baseline), or refused."""

    def __init__(self, scenario: Scenario, baseline: Responses | None = None) -> None:
        self._scenario = scenario
        self._answers: Responses = {svc: dict(ops) for svc, ops in (baseline or {}).items()}
        for service, methods in scenario.responses.items():
            self._answers.setdefault(service, {}).update(methods)
        self._clients: dict[str, BaseClient] = {}
        # (service, method) -> {(match entry index or None, page index or None)} served
        self._served: dict[tuple[str, str], set[tuple[int | None, int | None]]] = {}
        self.unanswered: list[str] = []

    def client(self, service_name: str, region_name: str | None = None, **kwargs) -> BaseClient:
        """The service's client. `region_name` and every other keyword are accepted, the way a
        runner passes them to `boto3.Session.client`, and ignored."""
        if service_name not in self._clients:
            client = _session().create_client(service_name, region_name=self._scenario.region)
            methods = {op: method for method, op in client.meta.method_to_api_mapping.items()}
            events = client.meta.events
            events.register_first("before-parameter-build.*.*", _keep_params, unique_id=_PARAMS_ID)
            events.register(
                "before-call.*.*", partial(self._serve, service_name, methods), unique_id=_SERVE_ID
            )
            events.register(
                "before-send.*.*",
                partial(self._refuse_send, service_name, methods),
                unique_id=_REFUSE_SEND_ID,
            )
            self._clients[service_name] = client
        return self._clients[service_name]

    def unused(self) -> list[str]:
        """Every scenario answer, `match` entry and page no call asked for; baseline answers
        are exempt. An answer never served at all is named once, as `<service>.<method>`; an
        unserved match entry as `<service>.<method>(<its params as sorted JSON>)`, the shape
        `unanswered` uses, so two entries of one operation stay distinguishable; an unserved
        page of a served answer or entry as that name plus ` page <n>`."""
        found: list[str] = []
        for service, methods in self._scenario.responses.items():
            for method, answer in methods.items():
                label = f"{service}.{method}"
                served = self._served.get((service, method), set())
                if not served:
                    found.append(label)
                elif "match" in answer:
                    for i, entry in enumerate(answer["match"]):
                        pages = {p for e, p in served if e == i}
                        found += _unused(entry, pages, f"{label}({_dumps(entry['params'])})")
                else:
                    found += _unused(answer, {p for _, p in served}, label)
        return found

    def _serve(self, service: str, methods: dict[str, str], model: OperationModel, context, **_):
        method = methods[model.name]
        params = context.get(_PARAMS, {})
        answer = self._answers.get(service, {}).get(method)
        if answer is None:
            raise self._unanswered(service, method, params, "the scenario does not answer it")
        entry = None
        if "match" in answer:
            fits = (i for i, e in enumerate(answer["match"]) if _fits(e["params"], params))
            entry = next(fits, None)
            if entry is None:
                raise self._unanswered(service, method, params, "no match entry fits its params")
            answer = answer["match"][entry]
        page = None
        if "error" in answer:
            parsed = {
                "Error": {"Code": answer["error"]["Code"], "Message": answer["error"]["Message"]},
                "ResponseMetadata": {"HTTPStatusCode": 400},
            }
            status = 400
        else:
            if "pages" in answer:
                page = _page_asked_for(service, model, params, len(answer["pages"]))
                if page is None:
                    raise self._unanswered(service, method, params, "a page token never issued")
                parsed = _serve_page(service, model, answer["pages"], page)
            else:
                parsed = _coerce(_without_metadata(answer["response"]), model.output_shape)
                more = _more_results(service, model)
                if more:  # the only page there is, so the last one
                    parsed[more] = False
            parsed["ResponseMetadata"] = {"HTTPStatusCode": 200}
            status = 200
        self._served.setdefault((service, method), set()).add((entry, page))
        return AWSResponse(None, status, {}, None), parsed

    def _unanswered(
        self, service: str, method: str, params: dict, reason: str
    ) -> UnansweredOperation:
        # Recorded before the caller sees the exception, so swallowing it hides nothing.
        call = f"{service}.{method}({_dumps(params)})"
        self.unanswered.append(call)
        return UnansweredOperation(f"scenario {self._scenario.name}: {call}: {reason}")

    def _ambient(self, kind: str, service_name: str) -> UnansweredOperation:
        # Recorded first, as in `_unanswered`.
        call = f"boto3.{kind}({json.dumps(service_name)})"
        self.unanswered.append(call)
        return UnansweredOperation(
            f"scenario {self._scenario.name}: {call}: built outside the scenario session, so it "
            "would read the default credential chain and answer from a real account; build "
            "every client from the session plan_for is given"
        )

    def _refuse_send(self, service: str, methods: dict[str, str], request, event_name: str, **_):
        # Only reachable when the serving path is broken. The prepared request no longer carries
        # the caller's params, so the record names the call without them; it is recorded before
        # raising for the same reason as `_unanswered`.
        method = methods[event_name.rsplit(".", 1)[-1]]
        self.unanswered.append(f"{service}.{method}: reached the network layer")
        raise UnansweredOperation(
            f"scenario {self._scenario.name}: {service}.{method} reached the network layer "
            f"({request.url}), and golden scenarios never send a request: the serving path is "
            "broken"
        )


# Capture, write and check


@dataclass(frozen=True)
class CapturedAccount:
    """One scenario-built account: its scope and its scenarios' findings, in file name order."""

    name: str
    scope: Scope
    candidates: list[Finding]


def load_adapter(tests_dir: Path) -> ModuleType:
    """Import an agent's `golden_capture.py` by file path, as a top-level module named
    `golden_capture`, so it loads the same way whether or not its tests directory is a package
    (iam-auditor's has an `__init__.py`, security-scanner's does not)."""
    path = Path(tests_dir) / _ADAPTER_FILE
    if not path.is_file():
        raise ScenarioError(f"{path}: no adapter, and an agent with scenarios needs one")
    spec = importlib.util.spec_from_file_location("golden_capture", path)
    if spec is None or spec.loader is None:
        raise ScenarioError(f"{path}: cannot be imported as a module")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    missing = [name for name in _ADAPTER_NAMES if not hasattr(module, name)]
    if missing:
        raise ScenarioError(f"{path}: the adapter must define {', '.join(missing)}")
    return module


def capture(tests_dir: Path) -> list[CapturedAccount]:
    """Every scenario under `tests_dir/golden_scenarios/`, run through the agent's adapter: one
    account per scenario `account`, sorted by name. Raises `ScenarioError` naming the scenario or
    the account on any of the rules in this module's "Capture"."""
    return _capture(Path(tests_dir))[1]


def write_fixture(tests_dir: Path) -> list[str]:
    """Rewrite `tests_dir/golden.json` with freshly captured scenario-built accounts (see this
    module's "The fixture and the check"), print one line per scenario-built candidate, then the
    file written and its to-do list, and return that list: `[]` means every expectation has its
    candidate and every candidate its expectation. Nothing is written when the capture fails."""
    tests_dir = Path(tests_dir)
    path = tests_dir / _FIXTURE_FILE
    stored = _stored_accounts(path)
    agent_id, accounts = _capture(tests_dir)
    kept = [a for a in stored if a["source"] == "captured"]
    taken = sorted({a["name"] for a in kept} & {a.name for a in accounts})
    if taken:
        raise ScenarioError(
            f"{path}: scenario account(s) {taken} share a name with a captured account; give "
            "the scenarios another account name"
        )
    expectations = {a["name"]: a["expectations"] for a in stored if a["source"] == "scenarios"}
    written = kept + [
        {
            "name": a.name,
            "source": "scenarios",
            "scope": _as_json(a.scope),
            "candidates": [_as_json(f) for f in a.candidates],
            "expectations": expectations.get(a.name, []),
        }
        for a in accounts
    ]
    path.write_text(json.dumps({"accounts": written}, indent=2) + "\n")
    for a in accounts:
        for f in a.candidates:
            print(_candidate_line(agent_id, a.name, f))
    print(f"wrote {path}")
    todo = _todo(expectations, accounts)
    if todo:
        print(
            f"{_FIXTURE_FILE} is not ready until each item below is resolved; capture again to "
            "check (it exits 1 until none is left):"
        )
        for item in todo:
            print(f"  {item}")
    return todo


def stale_accounts(tests_dir: Path) -> list[str]:
    """The scenario-built accounts whose scope or candidates differ from what `golden.json`
    holds, sorted; an account only one side has is stale too. `[]` means current. Captured
    accounts are not checked."""
    tests_dir = Path(tests_dir)
    stored = {
        a["name"]: a
        for a in _stored_accounts(tests_dir / _FIXTURE_FILE)
        if a["source"] == "scenarios"
    }
    fresh = {a.name: a for a in capture(tests_dir)}
    return [
        name
        for name in sorted(stored.keys() | fresh.keys())
        if name not in stored
        or name not in fresh
        or stored[name]["scope"] != _as_json(fresh[name].scope)
        or stored[name]["candidates"] != [_as_json(f) for f in fresh[name].candidates]
    ]


def main(argv: list[str]) -> int:
    """`capture <tests_dir>` rewrites `golden.json` and exits 1 while its to-do list is not
    empty; `check <tests_dir>` prints the stale scenario-built accounts and exits 1 when there are
    any. A failed capture, or a `golden.json` that `load_fixture` refuses, exits 1 with its
    reason and no traceback; a bad command line exits 2."""
    if len(argv) != 2 or argv[0] not in ("capture", "check"):
        print(_USAGE, file=sys.stderr)
        return 2
    command, tests_dir = argv[0], Path(argv[1])
    try:
        if command == "capture":
            return 1 if write_fixture(tests_dir) else 0
        stale = stale_accounts(tests_dir)
    except ValueError as e:  # a ScenarioError, or `load_fixture` refusing golden.json
        print(f"golden {command} failed: {e}", file=sys.stderr)
        return 1
    for name in stale:
        print(f"stale: {name}")
    if stale:
        print(f"run: python -m opsybots_agents.golden_scenarios capture {tests_dir}")
    return 1 if stale else 0


def _capture(tests_dir: Path) -> tuple[str, list[CapturedAccount]]:
    """`capture`, plus the adapter's agent id (empty when there are no scenarios)."""
    folder = tests_dir / _SCENARIOS_DIR
    paths = sorted(folder.glob("*.json"), key=lambda p: p.name) if folder.is_dir() else []
    scenarios = [load_scenario(p) for p in paths if p.name != _BASELINE_FILE]
    if not scenarios:
        return "", []
    adapter = load_adapter(tests_dir)
    baseline_path = folder / _BASELINE_FILE
    baseline = load_baseline(baseline_path) if baseline_path.is_file() else None
    by_account: dict[str, list[Scenario]] = {}
    for scenario in scenarios:
        if "/" in scenario.account or scenario.account == CAPTURED:
            raise ScenarioError(
                f"scenario {scenario.name}: account {scenario.account!r} would make its labels "
                f"ambiguous (a result reads <account>/<finding_id>, and the {CAPTURED!r} account "
                "keeps bare ids); use a name with no '/' that is not that one"
            )
        by_account.setdefault(scenario.account, []).append(scenario)
    accounts = [
        _capture_account(adapter, name, by_account[name], baseline) for name in sorted(by_account)
    ]
    return adapter.AGENT_ID, accounts


def _capture_account(
    adapter: ModuleType, name: str, scenarios: list[Scenario], baseline: Responses | None
) -> CapturedAccount:
    regions = sorted({s.region for s in scenarios})
    if len(regions) > 1:
        raise ScenarioError(
            f"account {name}: its scenarios run in {', '.join(regions)}, but an account has one "
            "scope and so one region; make one account per region"
        )
    naming: dict[str, list[str]] = {}
    for s in scenarios:
        for check in s.checks:
            naming.setdefault(check, []).append(s.name)
    shared = [
        f"check {c!r} is named by scenarios {', '.join(n)}" for c, n in naming.items() if n[1:]
    ]
    if shared:
        raise ScenarioError(
            f"account {name}: {'; '.join(shared)}; a check runs once per account, so merge those "
            "scenarios or move one to another account"
        )
    candidates: list[Finding] = []
    sources: dict[str, list[str]] = {}
    for s in scenarios:
        for f in _run_scenario(adapter, s, baseline):
            candidates.append(f)
            sources.setdefault(f.finding_id, []).append(s.name)
    dupes = [f"{fid!r} (from {', '.join(n)})" for fid, n in sources.items() if n[1:]]
    if dupes:
        raise ScenarioError(
            f"account {name}: duplicate finding_id {', '.join(dupes)}; a finding_id is unique "
            "within its account"
        )
    scope = Scope(aws_account_id=SYNTHETIC_ACCOUNT, aws_region=regions[0], environment="prod")
    return CapturedAccount(name=name, scope=scope, candidates=candidates)


def _run_scenario(
    adapter: ModuleType, scenario: Scenario, baseline: Responses | None
) -> list[Finding]:
    """One scenario's findings: a fresh session, the clock at `GOLDEN_EPOCH` and boto3's own
    clients refused for the whole run (plan build included), and the named plan entries in plan
    order through `run_scan`."""
    session = ScenarioSession(scenario, baseline)
    with ExitStack() as stack:
        stack.enter_context(_ambient_boto3_refused(session))
        try:
            for target in adapter.CLOCK_TARGETS:
                stack.enter_context(patch(target, new=lambda: GOLDEN_EPOCH))
            plan = list(adapter.plan_for(scenario, session))
        except Exception as e:
            raise ScenarioError(
                f"scenario {scenario.name}: the adapter failed: {type(e).__name__}: {e}"
            ) from e
        planned = [p.name for p in plan]
        missing = [c for c in scenario.checks if c not in planned]
        if missing:
            raise ScenarioError(
                f"scenario {scenario.name}: checks {missing} are not in the plan, which has "
                f"{', '.join(planned) or 'no entries'}"
            )
        results = [run_scan(p) for p in plan if p.name in scenario.checks]
    problems = []
    for r in results:
        if r.error:
            problems.append(f"check {r.name} errored: {r.error}")
        if r.unread:
            problems.append(f"check {r.name} was refused {_dumps(r.unread)}")
    if session.unanswered:
        problems.append(f"unanswered calls: {', '.join(session.unanswered)}")
    unused = session.unused()
    if unused:
        problems.append(f"unused answers (no call asked for them): {', '.join(unused)}")
    findings = [f for r in results for f in r.findings]
    if not findings:
        problems.append(f"its checks {', '.join(scenario.checks)} produced no finding")
    if problems:
        raise ScenarioError(f"scenario {scenario.name}: {'; '.join(problems)}")
    return findings


@contextmanager
def _ambient_boto3_refused(session: ScenarioSession) -> Iterator[None]:
    """Refuse every client and resource built through boto3 until the block exits.

    `boto3.client` and `boto3.resource` build through the default `boto3.session.Session`, so
    patching that class's `client` and `resource` covers them, and any `boto3.Session` a scanner
    builds for itself. Such a client reads the default credential chain, so a capture run on a
    workstation would write a real account's answers into a public `golden.json`. A refusal is an
    unanswered call: recorded in `session.unanswered`, then raised as `UnansweredOperation`. The
    scenario session is not a boto3 Session and builds its clients from the private botocore
    session, so it is untouched."""
    cls = boto3.session.Session
    originals = {name: getattr(cls, name) for name in ("client", "resource")}

    def refuse(kind: str):
        def refused(_self, service_name, *_args, **_kwargs):
            raise session._ambient(kind, service_name)

        return refused

    for name in originals:
        setattr(cls, name, refuse(name))
    try:
        yield
    finally:
        for name, original in originals.items():
            setattr(cls, name, original)


def _todo(stored: dict[str, list[dict]], accounts: list[CapturedAccount]) -> list[str]:
    """What stands between a freshly written fixture and a usable one, given each stored
    scenario-built account's expectations: every expectation whose candidate is gone (kept in the
    file, so `load_fixture` refuses it), every account that is gone taking expectations with it,
    then every candidate with no expectation. An item reads `<what> <where>: <what to do>`."""
    fresh = {a.name: a for a in accounts}
    orphaned: list[str] = []
    gone: list[str] = []
    for name, cases in sorted(stored.items()):
        ids = [c["finding_id"] for c in cases]
        if name not in fresh:
            if ids:
                gone.append(
                    f"account {name} is gone: no scenario names it now, and its expectations "
                    f"({', '.join(ids)}) went with it; if it was renamed, move them from git's "
                    "copy into the new account"
                )
            continue
        have = {f.finding_id for f in fresh[name].candidates}
        orphaned += [
            f"orphaned expectation {name}/{fid}: no candidate has that finding_id now, so "
            f"{_FIXTURE_FILE} will not load (nor capture again) until it is renamed to the "
            "candidate it describes or removed"
            for fid in ids
            if fid not in have
        ]
    missing = [
        f"no expectation for {a.name}/{f.finding_id}: write one from the rubric (the agent's "
        "golden tests fail until then)"
        for a in accounts
        for f in a.candidates
        if f.finding_id not in {c["finding_id"] for c in stored.get(a.name, [])}
    ]
    return orphaned + gone + missing


def _stored_accounts(path: Path) -> list[dict]:
    """The fixture's accounts exactly as stored, a legacy fixture as its one captured account;
    `[]` with no fixture yet. `load_fixture` reads the file first, so a malformed fixture is
    refused before anything is compared or rewritten."""
    if not path.is_file():
        return []
    load_fixture(path)
    data = json.loads(path.read_text())
    if "accounts" in data:
        return data["accounts"]
    return [
        {
            "name": CAPTURED,
            "source": "captured",
            "scope": data["scope"],
            "candidates": data["candidates"],
            "expectations": data["expectations"],
        }
    ]


def _as_json(model: BaseModel) -> Any:
    """A model as the fixture stores it: a datetime becomes its ISO-8601 text, and so on."""
    return json.loads(model.model_dump_json())


def _candidate_line(agent_id: str, account: str, finding: Finding) -> str:
    """What an expectation is written from: the draft, every final severity the contract lets
    the model reach, and the signals that bump it."""
    reachable = sorted(reachable_severities(agent_id, finding), key=RANK.__getitem__)
    keys, _cap = SIGNAL_BUMPS.get(agent_id, ((), None))
    signals = [key for key in keys if (finding.metadata or {}).get(key)]
    return (
        f"{account}/{finding.finding_id} draft={finding.severity} "
        f"reachable={','.join(reachable)} signals={','.join(signals) or 'none'}"
    )


# Loading and validation


def _read(path: Path, fields: tuple[str, ...]) -> dict:
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError) as e:
        raise ScenarioError(f"{path}: cannot be read as JSON: {e}") from None
    if not isinstance(doc, dict):
        raise ScenarioError(f"{path}: must be a JSON object")
    missing = [f for f in fields if f not in doc]
    unknown = sorted(set(doc) - set(fields))
    if missing or unknown:
        raise ScenarioError(
            f"{path}: must hold exactly {', '.join(fields)} (missing {missing}, unknown {unknown})"
        )
    return doc


def _check_responses(name: str, responses: Any) -> None:
    if not isinstance(responses, dict):
        raise ScenarioError(f"{name}: 'responses' must map service names to methods")
    for service, methods in responses.items():
        if service not in _known_services():
            raise ScenarioError(
                f"{name}: unknown service {service!r} (botocore {botocore.__version__})"
            )
        if not isinstance(methods, dict):
            raise ScenarioError(f"{name}: {service} must map method names to answers")
        mapping = _model_client(service).meta.method_to_api_mapping
        for method, answer in methods.items():
            if method not in mapping:
                raise ScenarioError(
                    f"{name}: {service} has no method {method!r} (botocore {botocore.__version__})"
                )
            model = _model_client(service).meta.service_model.operation_model(mapping[method])
            _check_answer(f"{name}: {service}.{method}", service, model, answer, "match")


def _check_answer(where: str, service: str, model: OperationModel, answer, also: str) -> None:
    """`also` is the one key allowed beside the kinds: `match` for an operation's answer,
    `params` for a match entry (which may not nest another match)."""
    kinds = _KINDS + (("match",) if also == "match" else ())
    if not isinstance(answer, dict):
        raise ScenarioError(f"{where}: an answer must be a JSON object")
    present = [k for k in kinds if k in answer]
    unknown = sorted(set(answer) - set(kinds) - {also})
    if len(present) != 1 or unknown:
        raise ScenarioError(
            f"{where}: an answer is exactly one of {', '.join(kinds)} "
            f"(found {present or 'none'}, unknown keys {unknown or 'none'})"
        )
    kind = present[0]
    value = answer[kind]
    if kind == "response":
        _validate(where, model, value)
        _check_content_only(where, service, model, value)
    elif kind == "error":
        if not isinstance(value, dict) or sorted(value) != ["Code", "Message"]:
            raise ScenarioError(f"{where}: an error is exactly Code and Message")
        if not all(isinstance(v, str) and v for v in value.values()):
            raise ScenarioError(f"{where}: an error's Code and Message must be non-empty strings")
    elif kind == "pages":
        if not isinstance(value, list) or not value:
            raise ScenarioError(f"{where}: pages must be a non-empty list of responses")
        _check_pageable(where, service, model)
        for i, page in enumerate(value):
            _validate(f"{where} page {i}", model, page)
            _check_content_only(f"{where} page {i}", service, model, page)
    else:  # match
        if not isinstance(value, list) or not value:
            raise ScenarioError(f"{where}: match must be a non-empty list of entries")
        for i, entry in enumerate(value):
            if not isinstance(entry, dict) or not isinstance(entry.get("params"), dict):
                raise ScenarioError(f"{where} match {i}: an entry needs a params object")
            _check_answer(f"{where} match {i}", service, model, entry, "params")


def _check_pageable(where: str, service: str, model: OperationModel) -> None:
    config = _paginator(service, model.name)
    if config is None:
        raise ScenarioError(f"{where}: pages given, but botocore has no paginator for it")
    members = model.output_shape.members
    for token in _as_list(config["output_token"]):
        if token not in members or members[token].type_name != "string":
            raise ScenarioError(
                f"{where}: pages given, but its output token {token!r} is not a plain string "
                "member, so the serving layer cannot set it"
            )
    if "more_results" in config and _more_results(service, model) is None:
        raise ScenarioError(
            f"{where}: pages given, but its more_results {config['more_results']!r} is not a "
            "top-level boolean member, so the serving layer cannot set it"
        )


def _check_content_only(where: str, service: str, model: OperationModel, response: dict) -> None:
    """A paginated operation's answers are content only: its output token and `more_results`
    members belong to the serving layer. An expression token (S3's `NextMarker ||
    Contents[-1].Key`) owns only its plain member names; `Contents` stays content."""
    config = _paginator(service, model.name)
    if config is None:
        return
    owned = [
        name.strip() for token in _as_list(config["output_token"]) for name in token.split("||")
    ]
    if "more_results" in config:
        owned.append(config["more_results"])
    authored = [name for name in owned if name in response]
    if authored:
        raise ScenarioError(
            f"{where}: {authored} belong to the paginator, and the serving layer sets them; a "
            "paginated operation's answers are content only (use `pages` for several pages)"
        )


def _validate(where: str, model: OperationModel, response) -> None:
    if not isinstance(response, dict):
        raise ScenarioError(f"{where}: a response must be a JSON object")
    body = _without_metadata(response)
    try:
        if model.output_shape is not None:
            validate_parameters(body, model.output_shape)
        elif body:
            raise ParamValidationError(report="the operation has no output, so answer {}")
    except ParamValidationError as e:
        report = e.kwargs.get("report", str(e)).replace("\n", "; ")
        raise ScenarioError(
            f"{where}: the response does not fit the operation's output shape: {report} "
            f"(botocore {botocore.__version__})"
        ) from None


# Serving


def _keep_params(params: dict, context: dict, **_) -> None:
    # Registered first, so the parameters are the caller's, before botocore's own handlers
    # rewrite them (S3 adds EncodingType, Route 53 strips id prefixes, and so on).
    context[_PARAMS] = copy.deepcopy(params)


def _fits(wanted: dict, params: dict) -> bool:
    return all(key in params and params[key] == value for key, value in wanted.items())


def _page_asked_for(service: str, model: OperationModel, params: dict, count: int) -> int | None:
    """The page an input-token parameter asks for, page 0 when none carries a token, and None
    for a token this layer never issued."""
    config = _paginator(service, model.name)
    carried = {params[t] for t in _as_list(config["input_token"]) if t in params}
    if not carried:
        return 0
    if len(carried) != 1:
        return None
    found = _PAGE_TOKEN_RE.fullmatch(str(carried.pop()))
    index = int(found.group(1)) if found else None
    return index if index is not None and index < count else None


def _serve_page(service: str, model: OperationModel, pages: list[dict], index: int) -> dict:
    page = _coerce(_without_metadata(pages[index]), model.output_shape)
    last = index == len(pages) - 1
    if not last:
        config = _paginator(service, model.name)
        for token in _as_list(config["output_token"]):
            page[token] = _PAGE_TOKEN.format(index + 1)
    more = _more_results(service, model)
    if more:
        page[more] = not last
    return page


def _coerce(value, shape: Shape | None):
    """A fresh copy of `value` with the types botocore's parser would have produced: a
    timestamp becomes an aware `datetime`, a blob becomes bytes.

    Timestamps go through `parse_to_aware_datetime` (which wraps `parse_timestamp`) so every
    one is in UTC: `parse_timestamp` alone puts an epoch number in the machine's LOCAL zone and
    leaves a zoneless string naive, and a candidate that formats a date would then differ from
    one machine to the next."""
    if shape is None:
        return copy.deepcopy(value)
    kind = shape.type_name
    if kind == "structure" and not shape.metadata.get("document"):
        members = shape.members
        return {k: _coerce(v, members.get(k)) for k, v in value.items()}
    if kind == "list":
        return [_coerce(v, shape.member) for v in value]
    if kind == "map":
        return {k: _coerce(v, shape.value) for k, v in value.items()}
    if kind == "timestamp":
        return parse_to_aware_datetime(value)
    if kind == "blob" and isinstance(value, str):
        return value.encode("utf-8")
    return copy.deepcopy(value)


def _unused(answer: dict, pages_served: set, label: str) -> list[str]:
    if not pages_served:
        return [label]
    if "pages" not in answer:
        return []
    return [f"{label} page {n}" for n in range(len(answer["pages"])) if n not in pages_served]


# The private botocore session and the models it loads


@cache
def _session() -> botocore.session.Session:
    # No profile and no config or credentials file: a stale AWS_PROFILE raises ProfileNotFound
    # when a client is built, and a profile's settings (FIPS endpoints, say) change how one is
    # built. The defaults mode and client-side monitoring are pinned too, because each reaches
    # the network from the environment alone: AWS_DEFAULTS_MODE=auto asks the instance metadata
    # service (169.254.169.254) for the region on every client built, and AWS_CSM_ENABLED sends
    # a UDP datagram per call. A tuple is (config name, env var, default, converter); with no
    # config name and no env var, only the default is ever read.
    session = botocore.session.Session(
        session_vars={
            "profile": (None, None, None, None),
            "config_file": (None, None, os.devnull, None),
            "credentials_file": (None, None, os.devnull, None),
            "defaults_mode": (None, None, "legacy", None),
            "csm_enabled": (None, None, False, None),
        }
    )
    session.set_credentials("golden", "golden")
    return session


@cache
def _known_services() -> frozenset[str]:
    return frozenset(_session().get_available_services())


@cache
def _model_client(service: str) -> BaseClient:
    # Built only to read its model and its method-to-operation mapping; never called.
    return _session().create_client(service, region_name="us-east-1")


@cache
def _paginator(service: str, operation: str) -> dict | None:
    try:
        return _session().get_paginator_model(service).get_paginator(operation)
    except (ValueError, DataNotFoundError):
        return None


def _more_results(service: str, model: OperationModel) -> str | None:
    """The paginator's `more_results` member when it is a top-level boolean of the output (IAM
    `IsTruncated`, KMS `Truncated`), which AWS sends on every page, false on the last; None when
    the operation has no paginator, its paginator has no `more_results`, or that member is
    nested in another (CloudFront's `DistributionList.IsTruncated`, which is content)."""
    name = (_paginator(service, model.name) or {}).get("more_results")
    members = model.output_shape.members if model.output_shape is not None else {}
    return name if name in members and members[name].type_name == "boolean" else None


def _as_list(value) -> list[str]:
    return list(value) if isinstance(value, list) else [value]


def _without_metadata(response: dict) -> dict:
    return {k: v for k, v in response.items() if k != "ResponseMetadata"}


def _dumps(params: dict) -> str:
    return json.dumps(params, sort_keys=True, default=str)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
