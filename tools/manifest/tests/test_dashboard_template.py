# SPDX-License-Identifier: Apache-2.0
"""The customer edition's dashboard template (customer-edition install package spec 4.2 to 4.11, 6.2).

Pins what a reviewer cannot see by reading one resource at a time: every function's code, signing and
environment; the custom resources' properties and the order they run in; the front door's must-nots;
every role's grants; the Cognito pool; and the template's per-release lines. A test here fails before
a stack does."""

import copy
import hashlib
import itertools
import json
import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools" / "manifest"))
from gen_footprint import load_cfn  # noqa: E402

PATH = "cloudformation/opsybots-dashboard.yaml"
TEXT = (REPO / PATH).read_text()
T = load_cfn(TEXT)
R = T["Resources"]
MANIFEST = json.loads((REPO / "agents.manifest.json").read_text())
VERSION = MANIFEST["artifactVersion"]
DEPLOYMENT = "ApiDeploymentV" + VERSION[1:].replace(".", "x")
ONBOARDING = load_cfn((REPO / "cloudformation" / "opsybots-onboarding.yaml").read_text())

BUCKET = {"Fn::If": ["UseDefaultArtifactBucket", {"Fn::Sub": "opsybots-artifacts-${AWS::Region}"}, {"Ref": "ArtifactBucket"}]}
VERSION_IN_MAP = {"Fn::FindInMap": ["Release", "Opsybots", "Version"]}
BOUNDARY = {"Fn::If": ["HasPermissionsBoundary", {"Ref": "PermissionsBoundaryArn"}, {"Ref": "AWS::NoValue"}]}

# Scan this account: the parameters that create this account's agents as the nested AgentsStack, and
# the values the template derives from them (the one-stack design, "The dashboard template: the
# AgentsStack resource").
# The agents this account runs: every released one. The form has no switch for them; an agent nobody
# wants is paused from the dashboard.
AGENT_CHOICES = {a["cfnParam"]: "yes" if a["onboardable"] else "no" for a in MANIFEST["agents"]}
SCAN_PARAMS = {"ScanThisAccount", "ScanRegions", "OrgContext", "AgentsResourcePrefix", "AgentsExternalId"}
PREFIX = {"Fn::If": ["HasAgentsResourcePrefix", {"Ref": "AgentsResourcePrefix"}, {"Fn::Sub": "opsybots-${AWS::AccountId}"}]}
EXTERNAL_ID = {
    "Fn::If": ["HasAgentsExternalId", {"Ref": "AgentsExternalId"}, {"Fn::Select": [2, {"Fn::Split": ["/", {"Ref": "AWS::StackId"}]}]}]
}
REGIONS = {"Fn::If": ["HasScanRegions", {"Ref": "ScanRegions"}, {"Ref": "AWS::Region"}]}
# Conditions that change only a value, never what exists or what waits (order_neutral_misuses proves
# it), so combinations() holds the parameters only they read at "".
ORDER_NEUTRAL_CONDITIONS = {"HasScanRegions", "HasAgentsResourcePrefix", "HasAgentsExternalId"}

APP_BASE_URL = {
    "Fn::If": [
        "HasDomain",
        {"Fn::Sub": "https://${DomainName}/app"},
        {"Fn::Sub": "https://${Api}.execute-api.${AWS::Region}.amazonaws.com/app"},
    ]
}
# The one address AI agents use. CloudFormation has no variables, so the template writes it out each time.
AGENT_BASES = ("https://${DomainName}/app", "https://${Api}.execute-api.${AWS::Region}.amazonaws.com/app")


def by_endpoint(text: str) -> dict:
    """`text` with {base} filled in: the domain's address when the execute-api one is off, else that one."""
    closed, kept = ({"Fn::Sub": text.replace("{base}", base)} for base in AGENT_BASES)
    return {"Fn::If": ["DisableEndpoint", closed, kept]}


MCP_URL = by_endpoint("{base}/mcp")
MCP_SCOPE = by_endpoint("{base}/mcp/findings.read")


def when_agents(value) -> dict:
    return {"Fn::If": ["AgentAccess", value, {"Ref": "AWS::NoValue"}]}


SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}


def of_type(t: str) -> dict:
    return {k: v for k, v in R.items() if v["Type"] == t}


def statements(role: str) -> dict:
    """Sid -> statement, for a role's one inline policy. A conditional statement is unwrapped."""
    [policy] = R[role]["Properties"]["Policies"]
    out = {}
    for s in policy["PolicyDocument"]["Statement"]:
        if "Fn::If" in s:
            s = s["Fn::If"][1]
        out[s["Sid"]] = s
    return out


def actions(stmt: dict) -> set:
    a = stmt["Action"]
    return set(a if isinstance(a, list) else [a])


def dicts(node):
    """Every mapping inside `node`, `node` itself included, depth first."""
    if isinstance(node, list):
        for item in node:
            yield from dicts(item)
    elif isinstance(node, dict):
        yield node
        for value in node.values():
            yield from dicts(value)


def parameter_refs(node, template: dict) -> set:
    """The parameters `node` names with a {"Ref": ...} anywhere inside it, Fn::If branches included."""
    return {d["Ref"] for d in dicts(node) if set(d) == {"Ref"} and d["Ref"] in template["Parameters"]}


# ---- what depends on what ------------------------------------------------------------------------
#
# CloudFormation creates a resource only after every resource it references or lists in DependsOn.
# These three helpers rebuild that graph from the parsed template, so a test can say "everything
# else is created before this one". Each takes the resource map as an optional last argument so the
# tests can run them on literal cases and prove they find what they should.

_SUB_NAME = re.compile(r"\$\{([^}]+)\}")


def refs(node, resources: dict | None = None) -> set:
    """Every RESOURCE logical id `node` references.

    Walks dicts and lists and reads: {"Ref": X}; {"Fn::GetAtt": "A.B"} or ["A", "B"]; the ${X} and
    ${X.Attr} names in an Fn::Sub string (the one-string form and the [string, {vars}] form; a name
    that is a key of the vars map is that variable, not a resource, and the vars' values are walked);
    and BOTH branches of Fn::If (its first element is a condition name). Only names that are keys of
    `resources` survive, so AWS::Region, parameters and conditions drop out."""
    resources = R if resources is None else resources
    found: set = set()

    def walk(n):
        if isinstance(n, list):
            for item in n:
                walk(item)
        elif isinstance(n, dict):
            for key, value in n.items():
                if key == "Ref":
                    found.add(value)
                elif key == "Fn::GetAtt":
                    found.add((value.split(".")[0]) if isinstance(value, str) else value[0])
                elif key == "Fn::Sub":
                    text, variables = (value, {}) if isinstance(value, str) else value
                    for name in _SUB_NAME.findall(text):
                        head = name.split(".")[0]
                        if not head.startswith("!") and head not in variables:
                            found.add(head)
                    walk(list(variables.values()))
                elif key == "Fn::If":
                    walk(value[1:])
                else:
                    walk(value)

    walk(node)
    return {name for name in found if name in resources}


def direct(name: str, resources: dict | None = None) -> set:
    """The resources `name` references in its properties, plus its DependsOn."""
    resources = R if resources is None else resources
    depends = resources[name].get("DependsOn", [])
    return refs(resources[name].get("Properties", {}), resources) | set([depends] if isinstance(depends, str) else depends)


def transitive(start: str, step) -> set:
    """Everything reachable from `start` by applying `step` (node -> the nodes it points at) again and again."""
    seen: set = set()
    todo = [start]
    while todo:
        for nxt in step(todo.pop()):
            if nxt not in seen:
                seen.add(nxt)
                todo.append(nxt)
    return seen


def closure(name: str, resources: dict | None = None) -> set:
    """Everything `name` waits for, directly or through others."""
    return transitive(name, lambda node: direct(node, resources))


# ---- the same question under every parameter combination -----------------------------------------
#
# `refs` follows BOTH branches of every Fn::If and ignores each resource's Condition, so `closure` alone
# proves only "Install waits for X under SOME parameters". Install must be the last resource of EVERY
# stack, whatever the customer's parameters (the admin's welcome email is a create's last act, so no
# resource that could still fail may be created after it). `ordering_misses` therefore asks, for each
# allowed combination of the parameters the template's Conditions and Rules read: which resources exist,
# what each one waits for once its Fn::If branches are chosen, and whether every existing resource is
# upstream of Install and every reference names a resource that exists. It returns what it finds wrong
# (an empty list when the template is right), so the real test asserts [] and the self-tests below
# assert a mutated template is caught.

REGION = "us-east-1"  # a supported home region, for the SupportedLaunchRegion rule
NO_VALUE = object()  # what {"Ref": "AWS::NoValue"} resolves to; resolve() drops it


def operand(expr, params: dict):
    """A literal string, or the value of a parameter or of AWS::Region."""
    if isinstance(expr, str):
        return expr
    if isinstance(expr, dict) and set(expr) == {"Ref"}:
        return REGION if expr["Ref"] == "AWS::Region" else params[expr["Ref"]]
    raise ValueError(f"cannot evaluate the operand {expr!r}")


def holds(expr: dict, params: dict, conditions: dict | None = None) -> bool:
    """Evaluate a Conditions or Rules expression for one combination of parameter values.

    Supports exactly the functions the template uses; anything else raises, so a template that starts
    using a new function fails this test loudly instead of being read wrongly."""
    [(fn, arg)] = expr.items()
    if fn == "Fn::Equals":
        return operand(arg[0], params) == operand(arg[1], params)
    if fn == "Fn::Not":
        return not holds(arg[0], params, conditions)
    if fn == "Fn::And":
        return all(holds(a, params, conditions) for a in arg)
    if fn == "Fn::Or":
        return any(holds(a, params, conditions) for a in arg)
    if fn == "Fn::Condition":
        return conditions[arg]
    if fn == "Fn::Contains":  # [list of strings, value]
        return operand(arg[1], params) in arg[0]
    raise ValueError(f"cannot evaluate the function {fn}")


class ConditionValues(dict):
    """Condition name -> bool for one combination of parameter values, each computed when first asked."""

    def __init__(self, template: dict, params: dict):
        super().__init__()
        self.definitions, self.params = template["Conditions"], params

    def __missing__(self, name: str) -> bool:
        self[name] = holds(self.definitions[name], self.params, self)
        return self[name]


def resolve(node, conditions: dict):
    """`node` as it reads in one combination: every Fn::If replaced by the branch taken, every
    AWS::NoValue dropped from its list or mapping."""
    if isinstance(node, list):
        return [item for item in (resolve(n, conditions) for n in node) if item is not NO_VALUE]
    if isinstance(node, dict):
        if node == {"Ref": "AWS::NoValue"}:
            return NO_VALUE
        if set(node) == {"Fn::If"}:
            name, yes, no = node["Fn::If"]
            return resolve(yes if conditions[name] else no, conditions)
        resolved = {key: resolve(value, conditions) for key, value in node.items()}
        return {key: value for key, value in resolved.items() if value is not NO_VALUE}
    return node


def parameters_read(template: dict) -> list:
    """The parameters the Conditions and Rules read, in template order."""
    read: set = set()

    def walk(n):
        if isinstance(n, list):
            for item in n:
                walk(item)
        elif isinstance(n, dict):
            if set(n) == {"Ref"} and n["Ref"] in template["Parameters"]:
                read.add(n["Ref"])
            for value in n.values():
                walk(value)

    walk([template["Conditions"], template.get("Rules", {})])
    return [name for name in template["Parameters"] if name in read]


def rule_holds(rule: dict, params: dict) -> bool:
    """A Rules entry holds when its RuleCondition is false, or when every one of its assertions is true."""
    if "RuleCondition" in rule and not holds(rule["RuleCondition"], params):
        return True
    return all(holds(assertion["Assert"], params) for assertion in rule["Assertions"])


def combinations(template: dict) -> list:
    """Every combination of those parameters that the Rules allow. A parameter that only
    ORDER_NEUTRAL_CONDITIONS read takes the empty string alone: those conditions never choose what exists
    or what waits (order_neutral_misuses), and it stays in each combination because resolving their
    Fn::If reads it. A parameter with AllowedValues takes each of them; any other takes the empty string
    and one non-empty value."""
    names = parameters_read(template)
    conditions = template["Conditions"]
    others = [expr for name, expr in conditions.items() if name not in ORDER_NEUTRAL_CONDITIONS]
    neutral = parameter_refs([conditions[c] for c in ORDER_NEUTRAL_CONDITIONS if c in conditions], template)
    neutral -= parameter_refs([others, template.get("Rules", {})], template)
    options = [[""] if name in neutral else template["Parameters"][name].get("AllowedValues") or ["", "set"] for name in names]
    combos = (dict(zip(names, values)) for values in itertools.product(*options))
    return [params for params in combos if all(rule_holds(rule, params) for rule in template.get("Rules", {}).values())]


def resolved_dependencies(resource: dict, conditions: dict, resources: dict) -> set:
    """What one resource waits for in one combination: the resources its resolved Properties reference,
    plus its DependsOn."""
    depends = resolve(resource.get("DependsOn", []), conditions)
    return refs(resolve(resource.get("Properties", {}), conditions), resources) | set([depends] if isinstance(depends, str) else depends)


def ordering_misses(template: dict) -> list:
    """What is wrong with the template's order under any allowed combination of parameters: an existing
    resource Install does not wait for, or a reference (in a resource's Properties or DependsOn, or in an
    existing Output) to a resource that does not exist in that combination. Empty when the template is right."""
    resources, misses = template["Resources"], []
    for params in combinations(template):
        conditions = ConditionValues(template, params)
        exist = {name for name, r in resources.items() if "Condition" not in r or conditions[r["Condition"]]}
        waits_for = {name: resolved_dependencies(resources[name], conditions, resources) for name in exist}
        upstream = transitive("Install", lambda node: waits_for.get(node, set()))
        where = ", ".join(f"{k}={v!r}" for k, v in params.items() if v not in ("", "no")) or "all defaults"
        for name in sorted(exist - {"Install"} - upstream):
            misses.append(f"[{where}] {name} exists but Install does not wait for it")
        for name in sorted(waits_for):
            for dep in sorted(waits_for[name] - exist):
                misses.append(f"[{where}] {name} waits for {dep}, which does not exist")
        for name, output in template["Outputs"].items():
            if "Condition" in output and not conditions[output["Condition"]]:
                continue
            for dep in sorted(refs(resolve(output["Value"], conditions), resources) - exist):
                misses.append(f"[{where}] output {name} reads {dep}, which does not exist")
    return misses


# ---- shape -------------------------------------------------------------------------------------


def test_the_template_is_listed_for_rendering_and_starts_with_its_licence():
    assert PATH in MANIFEST["signedTemplates"]
    assert TEXT.startswith("# SPDX-License-Identifier: Apache-2.0\n")


def test_the_parameters_are_the_spec_list():
    assert set(T["Parameters"]) == {
        "OrganizationName", "AdminEmail", "DomainName", "CertificateArn", "HostedZoneId",
        "DisableExecuteApiEndpoint", "ReportSenderEmail", "AlarmEmail", "EnableWaf",
        "EnableAgentAccess", "CheckForUpdates", "AdditionalSigningProfileArns", "ArtifactBucket",
        "PermissionsBoundaryArn", "ResourcePrefix",
    } | SCAN_PARAMS
    assert T["Parameters"]["OrganizationName"]["MaxLength"] == 100
    assert T["Parameters"]["EnableWaf"]["Default"] == "no"
    assert T["Parameters"]["ResourcePrefix"]["AllowedPattern"] == "^[a-z][a-z0-9-]{1,30}$"
    for shared in ("AdditionalSigningProfileArns", "ArtifactBucket", "PermissionsBoundaryArn"):
        assert T["Parameters"][shared]["AllowedPattern"] == ONBOARDING["Parameters"][shared]["AllowedPattern"], shared


def test_the_rules_bound_the_regions_and_the_domain_parameters():
    rules = T["Rules"]
    assert set(rules) == {"SupportedLaunchRegion", "CertificateNeedsDomain", "HostedZoneNeedsDomain", "DisabledEndpointNeedsDomainAndZone"}
    # The same six home regions as the agents template: where DSQL and the artifacts both exist.
    assert rules["SupportedLaunchRegion"]["Assertions"][0]["Assert"] == ONBOARDING["Rules"]["SupportedLaunchRegion"]["Assertions"][0]["Assert"]
    disabled = rules["DisabledEndpointNeedsDomainAndZone"]
    assert disabled["RuleCondition"] == {"Fn::Equals": [{"Ref": "DisableExecuteApiEndpoint"}, "yes"]}


# ---- scan this account: the nested agents stack (the one-stack design) ----------------------------


def test_the_scan_this_account_parameters_mirror_the_agents_template():
    p, o = T["Parameters"], ONBOARDING["Parameters"]
    assert {k: p["ScanThisAccount"][k] for k in ("Type", "AllowedValues", "Default")} == {"Type": "String", "AllowedValues": ["yes", "no"], "Default": "yes"}
    assert p["OrgContext"] == o["OrgContext"]
    assert p["ScanRegions"]["AllowedPattern"] == "^$|" + o["Regions"]["AllowedPattern"]
    assert p["AgentsResourcePrefix"]["AllowedPattern"] == "^$|" + o["ResourcePrefix"]["AllowedPattern"]
    assert p["AgentsExternalId"]["AllowedPattern"] == "^$|^.{8,}$"
    for name in ("ScanRegions", "AgentsResourcePrefix", "AgentsExternalId"):
        assert p[name]["Default"] == "", name


def test_the_form_starts_with_the_required_settings_and_ends_with_the_advanced_ones():
    # CloudFormation shows every parameter, in the groups' order, so the order is all the form has.
    groups = [(g["Label"]["default"], g["Parameters"]) for g in T["Metadata"]["AWS::CloudFormation::Interface"]["ParameterGroups"]]
    required = [name for name, p in T["Parameters"].items() if "Default" not in p]
    assert groups[0] == ("Required: your organization", required)
    assert groups[1] == ("Scan this account (optional)", ["ScanThisAccount", "ScanRegions", "OrgContext"])
    assert all(label.endswith("(optional)") for label, _ in groups[1:-1]), groups
    assert groups[-1] == ("Advanced (most people leave these as they are)", [
        "ResourcePrefix", "ArtifactBucket", "PermissionsBoundaryArn", "AdditionalSigningProfileArns",
        "AgentsResourcePrefix", "AgentsExternalId"])
    # A parameter in no group lands under "Other parameters", after Advanced.
    placed = [name for _, names in groups for name in names]
    assert sorted(placed) == sorted(T["Parameters"])


def test_every_setting_has_a_plain_name_of_its_own():
    labels = {name: label["default"] for name, label in T["Metadata"]["AWS::CloudFormation::Interface"]["ParameterLabels"].items()}
    assert set(labels) == set(T["Parameters"])
    assert len(set(labels.values())) == len(labels)
    for name, label in labels.items():
        # A code name would be one word with a capital inside it, as the parameters' own names are.
        assert not re.search(r"\b[A-Z][a-z]+[A-Z]", label), (name, label)


def test_the_form_never_sends_a_reader_to_a_setting_by_its_code_name():
    # The console shows a labelled parameter by its label, so a description or a refusal that names
    # another one by its code name points at nothing on the page.
    shown = {name: p["Description"] for name, p in T["Parameters"].items()}
    shown |= {f"{rule}[{i}]": a["AssertDescription"] for rule, r in T["Rules"].items() for i, a in enumerate(r["Assertions"])}
    named = {where: [n for n in T["Parameters"] if re.search(rf"\b{n}\b", text)] for where, text in shown.items()}
    assert {where: names for where, names in named.items() if names} == {}


def test_every_released_agent_is_on_and_the_form_has_no_switch_for_one():
    assert not [name for name in T["Parameters"] if name.startswith("Deploy")]
    params = R["AgentsStack"]["Properties"]["Parameters"]
    assert {k: v for k, v in params.items() if k.startswith("Deploy")} == AGENT_CHOICES
    assert R["Install"]["Properties"]["ThisAccount"]["Fn::If"][1]["Agents"] == AGENT_CHOICES
    # An account connected from the dashboard starts with the same agents.
    assert {n: p["Default"] for n, p in ONBOARDING["Parameters"].items() if n.startswith("Deploy")} == AGENT_CHOICES


def test_the_agents_stack_is_the_releases_onboarding_template_and_survives_its_parent():
    s = R["AgentsStack"]
    assert s["Type"] == "AWS::CloudFormation::Stack" and s["Condition"] == "ScansThisAccount" and s["DependsOn"] == "Prepare"
    # Kept by every operation except a failed one that created it, so a failed first install leaves
    # nothing behind to refuse the retry for its bucket name.
    assert s["DeletionPolicy"] == "RetainExceptOnCreate" and s["UpdateReplacePolicy"] == "Retain"
    assert s["Properties"]["TemplateURL"] == {"Fn::Sub": [
        "https://${Bucket}.s3.${AWS::Region}.amazonaws.com/cloudformation/${Version}/opsybots-onboarding.yaml",
        {"Bucket": BUCKET, "Version": VERSION_IN_MAP}]}


def test_the_agents_stack_passes_every_agents_template_parameter_but_the_version():
    params = R["AgentsStack"]["Properties"]["Parameters"]
    # Left out, ArtifactVersion takes the agents template's own default, its release's version.
    assert set(params) == set(ONBOARDING["Parameters"]) - {"ArtifactVersion"}
    # Adoption depends on this value: an existing agents stack trusts the parent's DashboardRole.
    assert params["DashboardPrincipalArn"] == {"Fn::GetAtt": "DashboardRole.Arn"}
    assert params["ExternalId"] == EXTERNAL_ID and params["Regions"] == REGIONS and params["ResourcePrefix"] == PREFIX
    for same in ("ArtifactBucket", "PermissionsBoundaryArn", "AdditionalSigningProfileArns", "OrgContext"):
        assert params[same] == {"Ref": same}, same


def test_install_and_prepare_carry_this_account_only_when_it_is_scanned():
    cond, body, other = R["Install"]["Properties"]["ThisAccount"]["Fn::If"]
    assert cond == "ScansThisAccount" and other == {"Ref": "AWS::NoValue"}
    assert body["StackId"] == {"Ref": "AgentsStack"} and body["ResourcePrefix"] == PREFIX
    assert body["ExternalId"] == EXTERNAL_ID and body["Regions"] == REGIONS
    assert set(body) == {"StackId", "ResourcePrefix", "ExternalId", "Regions", "Agents", "OrgContext"}
    # The install function does not read this one: it is here so that changing it reruns the smoke check.
    assert body["OrgContext"] == {"Ref": "OrgContext"}
    assert R["Prepare"]["Properties"]["ThisAccount"] == {"Fn::If": ["ScansThisAccount", {"ResourcePrefix": PREFIX}, {"Ref": "AWS::NoValue"}]}


def under_scan(condition, template: dict) -> bool:
    """ScansThisAccount itself, or a condition that cannot hold without it: an Fn::And with such a
    condition among its operands. An Fn::Or or an Fn::Not does not count."""
    if condition == "ScansThisAccount":
        return True
    expr = template["Conditions"].get(condition) if isinstance(condition, str) else None
    if not (isinstance(expr, dict) and "Fn::And" in expr):
        return False
    return any(isinstance(o, dict) and under_scan(o.get("Fn::Condition"), template) for o in expr["Fn::And"])


def scan_uses_outside_the_condition(template: dict) -> list:
    """Breaches of the adoption rule, as "<resource or Outputs>: <name>", sorted. Outside AgentsStack
    (every resource and the Outputs), each use of AgentsStack (a Ref, an Fn::GetAtt or a ${AgentsStack}
    in an Fn::Sub) or of a Scan this account parameter (a Ref or a ${Name} in an Fn::Sub) that is not
    inside the true branch of an Fn::If on ScansThisAccount, nor in a resource or output conditional
    on it (`under_scan`)."""
    found = set()

    def flag(name: str, where: str):
        if name == "AgentsStack" or name in SCAN_PARAMS:
            found.add(f"{where}: {name}")

    def walk(node, where: str):
        if isinstance(node, list):
            for item in node:
                walk(item, where)
        elif isinstance(node, dict):
            for key, value in node.items():
                if key == "Fn::If" and under_scan(value[0], template):
                    walk(value[2], where)  # the false branch only: the true one exists only when scanned
                elif key == "Ref":
                    flag(value, where)
                elif key == "Fn::GetAtt":
                    flag(value.split(".")[0] if isinstance(value, str) else value[0], where)
                elif key == "Fn::Sub":
                    text, variables = (value, {}) if isinstance(value, str) else value
                    for name in _SUB_NAME.findall(text):
                        if name.split(".")[0] not in variables:
                            flag(name.split(".")[0], where)
                    walk(list(variables.values()), where)
                else:
                    walk(value, where)

    for name, resource in template["Resources"].items():
        if name != "AgentsStack" and not under_scan(resource.get("Condition"), template):
            walk(resource, name)
    for output in template["Outputs"].values():
        if not under_scan(output.get("Condition"), template):
            walk(output, "Outputs")
    return sorted(found)


def test_everything_scan_this_account_adds_outside_the_agents_stack_sits_under_its_condition():
    # The adoption rule (spec, "One rule keeps adoption possible"): with ScanThisAccount = no, removing
    # every such use leaves a template whose only difference from the running stack is AgentsStack.
    assert scan_uses_outside_the_condition(T) == []


def test_the_adoption_rule_check_catches_a_bare_use():
    broken = copy.deepcopy(T)
    broken["Resources"]["Install"]["Properties"]["Settings"].append({"Ref": "ScanRegions"})
    assert scan_uses_outside_the_condition(broken) == ["Install: ScanRegions"]
    broken = copy.deepcopy(T)
    broken["Outputs"]["AgentsStackId"] = {"Value": {"Ref": "AgentsStack"}}
    assert scan_uses_outside_the_condition(broken) == ["Outputs: AgentsStack"]
    broken = copy.deepcopy(T)
    broken["Outputs"]["AgentsRegions"] = {"Value": {"Fn::Sub": "${ScanRegions} for ${AgentsStack.Outputs.Bucket}"}}
    assert scan_uses_outside_the_condition(broken) == ["Outputs: AgentsStack", "Outputs: ScanRegions"]
    # Under the condition, either way, is allowed, and so is a condition that cannot hold without it.
    for allowed in ({"Value": {"Fn::If": ["ScansThisAccount", {"Ref": "AgentsStack"}, ""]}},
                    {"Condition": "ScansThisAccount", "Value": {"Ref": "AgentsStack"}},
                    {"Condition": "AlertsThisAccount", "Value": {"Ref": "AgentsStack"}}):
        fine = copy.deepcopy(T)
        fine["Outputs"]["AgentsStackId"] = allowed
        assert scan_uses_outside_the_condition(fine) == [], allowed
    # A condition that can hold without it is no shelter: HasAlarmEmail alone, or an Fn::Or with it.
    broken = copy.deepcopy(T)
    broken["Resources"]["FindingsKeyAlertEmail"]["Condition"] = "HasAlarmEmail"
    assert scan_uses_outside_the_condition(broken) == ["FindingsKeyAlertEmail: AgentsStack"]
    broken = copy.deepcopy(T)
    broken["Conditions"]["AlertsThisAccount"] = {"Fn::Or": [{"Fn::Condition": "ScansThisAccount"}, {"Fn::Condition": "HasAlarmEmail"}]}
    assert scan_uses_outside_the_condition(broken) == ["FindingsKeyAlertEmail: AgentsStack"]


def order_neutral_misuses(template: dict) -> list:
    """Where an order-neutral condition would decide what exists or what waits: each resource or output
    whose Condition is one of ORDER_NEUTRAL_CONDITIONS, each Fn::If on one of them whose branches
    reference a resource, and each other condition that reads one of them through Fn::Condition."""
    resources, misuses = template["Resources"], []
    for kind, items in (("resource", resources), ("output", template["Outputs"])):
        for name, item in items.items():
            if item.get("Condition") in ORDER_NEUTRAL_CONDITIONS:
                misuses.append(f"{kind} {name}: Condition {item['Condition']}")
            for d in dicts(item):
                if "Fn::If" in d and d["Fn::If"][0] in ORDER_NEUTRAL_CONDITIONS and refs(d["Fn::If"][1:], resources):
                    misuses.append(f"{kind} {name}: Fn::If on {d['Fn::If'][0]} picks {', '.join(sorted(refs(d['Fn::If'][1:], resources)))}")
    for name, expr in template["Conditions"].items():
        read = {d["Fn::Condition"] for d in dicts(expr) if "Fn::Condition" in d} & ORDER_NEUTRAL_CONDITIONS
        if name not in ORDER_NEUTRAL_CONDITIONS and read:
            misuses.append(f"condition {name}: reads {', '.join(sorted(read))}")
    return misuses


def test_the_order_neutral_conditions_never_choose_a_resource():
    # Why combinations() may skip their parameters: they change values, never what exists or what waits.
    assert order_neutral_misuses(T) == []


def test_the_order_neutral_check_catches_a_condition_that_chooses():
    # So the check above cannot pass vacuously: each way such a condition could choose is caught.
    broken = copy.deepcopy(T)
    broken["Resources"]["Install"]["Properties"]["Settings"].append({"Fn::If": ["HasScanRegions", {"Ref": "ApiStage"}, ""]})
    assert order_neutral_misuses(broken) == ["resource Install: Fn::If on HasScanRegions picks ApiStage"]
    broken = copy.deepcopy(T)
    broken["Outputs"]["Regions"] = {"Condition": "HasScanRegions", "Value": {"Ref": "ScanRegions"}}
    assert order_neutral_misuses(broken) == ["output Regions: Condition HasScanRegions"]
    broken = copy.deepcopy(T)
    broken["Conditions"]["WiderScan"] = {"Fn::And": [{"Fn::Condition": "HasScanRegions"}, {"Fn::Condition": "HasDomain"}]}
    assert order_neutral_misuses(broken) == ["condition WiderScan: reads HasScanRegions"]


# ---- the version (spec 4.4) -------------------------------------------------------


def test_the_version_lives_in_one_mapping_and_two_deployment_ids():
    assert T["Mappings"]["Release"] == {"Opsybots": {"Version": VERSION}}
    deployments = sorted(n for n, d in of_type("AWS::ApiGateway::Deployment").items() if d["Properties"]["RestApiId"] == {"Ref": "Api"})
    assert deployments == [DEPLOYMENT, f"{DEPLOYMENT}Closed"]
    assert R[DEPLOYMENT]["Condition"] == "KeepEndpoint"
    assert R[f"{DEPLOYMENT}Closed"]["Condition"] == "DisableEndpoint"
    assert R["ApiStage"]["Properties"]["DeploymentId"] == {
        "Fn::If": ["DisableEndpoint", {"Ref": f"{DEPLOYMENT}Closed"}, {"Ref": DEPLOYMENT}]
    }
    assert len(re.findall(r"(?m)^\s+Version: v\d+\.\d+\.\d+\s*$", TEXT)) == 1
    assert "ArtifactVersion" not in T["Parameters"]


# ---- functions (spec 4.5, 4.11) -----------------------------------------------------------------

FUNCTIONS = {
    "WebFunction": ("web.zip", "index.handler", 2048, 60, "DashboardRole"),
    "JobsFunction": ("jobs.zip", "lambda-jobs.handler", 2048, 840, "DashboardRole"),
    "InstallFunction": ("jobs.zip", "lambda-install.handler", 1024, 900, "InstallRole"),
}


def test_every_function_runs_signed_code_from_the_release_layout():
    assert set(of_type("AWS::Lambda::Function")) == set(FUNCTIONS)
    for name, (zipname, handler, memory, timeout, role) in FUNCTIONS.items():
        p = R[name]["Properties"]
        assert p["CodeSigningConfigArn"] == {"Fn::GetAtt": "CodeSigningConfig.CodeSigningConfigArn"}, name
        assert p["Code"] == {"S3Bucket": BUCKET, "S3Key": {"Fn::Sub": [f"dashboard/${{Version}}/{zipname}", {"Version": VERSION_IN_MAP}]}}, name
        assert (p["Handler"], p["MemorySize"], p["Timeout"]) == (handler, memory, timeout), name
        assert p["Runtime"] == "nodejs24.x" and p["Architectures"] == ["x86_64"], name
        assert p["Role"] == {"Fn::GetAtt": f"{role}.Arn"}, name
        assert "ReservedConcurrentExecutions" not in p and "VpcConfig" not in p, name


def test_the_code_signing_config_matches_the_onboarding_templates():
    mine = R["CodeSigningConfig"]["Properties"]
    theirs = ONBOARDING["Resources"]["CodeSigningConfig"]["Properties"]
    assert mine["AllowedPublishers"] == theirs["AllowedPublishers"]
    assert mine["CodeSigningPolicies"] == {"UntrustedArtifactOnDeployment": "Enforce"}
    assert T["Mappings"]["RegionToSigningProfile"] == ONBOARDING["Mappings"]["RegionToSigningProfile"]


def env(name: str) -> dict:
    return R[name]["Properties"]["Environment"]["Variables"]


def test_each_functions_environment_is_exactly_the_spec_table():
    common = {"DSQL_ENDPOINT": {"Fn::GetAtt": "Database.Endpoint"}}
    assert env("WebFunction") == common | {
        "CONTROL_PLANE_KMS_KEY_ARN": {"Fn::GetAtt": "ControlPlaneKey.Arn"},
        "APP_BASE_URL": APP_BASE_URL,
        "COGNITO_REGION": {"Ref": "AWS::Region"},
        "COGNITO_USER_POOL_ID": {"Ref": "UserPool"},
        "COGNITO_CLIENT_ID": {"Ref": "UserPoolClient"},
        "COGNITO_CLIENT_SECRET_ARN": {"Ref": "CognitoClientSecret"},
        "OPSYBOTS_INSTALL_ADMIN_EMAIL": {"Ref": "AdminEmail"},
        "OPSYBOTS_HUB_PRINCIPAL_ARN": {"Fn::GetAtt": "DashboardRole.Arn"},
        # The Updates page's stack id and artifact bucket (check-in and updates spec 4.8): the web function only.
        "OPSYBOTS_STACK_ID": {"Ref": "AWS::StackId"},
        "OPSYBOTS_ARTIFACT_BUCKET": {"Fn::If": ["UseDefaultArtifactBucket", {"Ref": "AWS::NoValue"}, {"Ref": "ArtifactBucket"}]},
        "OPSYBOTS_CHECK_FOR_UPDATES": {"Ref": "CheckForUpdates"},
        # Read, never sent from: whether to say the weekly email is set up on this install.
        "REPORT_FROM_EMAIL": {"Fn::If": ["HasReportSender", {"Ref": "ReportSenderEmail"}, {"Ref": "AWS::NoValue"}]},
        # Agent access: the function takes any one missing as off, so all four are there or none is.
        "OPSYBOTS_MCP_URL": when_agents(MCP_URL),
        "OPSYBOTS_MCP_SIGN_IN_URL": when_agents({"Fn::Sub": "https://${SignInDomain}.auth.${AWS::Region}.amazoncognito.com"}),
        "OPSYBOTS_MCP_APPS_CLIENT_ID": when_agents({"Ref": "AgentAppsClient"}),
        "OPSYBOTS_MCP_OPS_AGENT_CLIENT_ID": when_agents({"Ref": "OpsAgentClient"}),
        "JOBS_FUNCTION_NAME": {"Fn::Sub": "${ResourcePrefix}-dashboard-jobs"},
        "NEXT_SERVER_ACTIONS_ENCRYPTION_KEY": {"Fn::GetAtt": "ServerActionsKey.Key"},
        "OPEN_NEXT_FORCE_NON_EMPTY_RESPONSE": "true",
        "DB_POOL_MAX": "3",
        "DB_POOL_IDLE_TIMEOUT_MS": "0",
    }
    assert env("JobsFunction") == common | {
        "CONTROL_PLANE_KMS_KEY_ARN": {"Fn::GetAtt": "ControlPlaneKey.Arn"},
        "APP_BASE_URL": APP_BASE_URL,
        "COGNITO_REGION": {"Ref": "AWS::Region"},
        "REPORT_FROM_EMAIL": {"Fn::If": ["HasReportSender", {"Ref": "ReportSenderEmail"}, {"Ref": "AWS::NoValue"}]},
        "OPSYBOTS_CHECK_FOR_UPDATES": {"Ref": "CheckForUpdates"},
    }
    assert env("InstallFunction") == common | {
        "COGNITO_REGION": {"Ref": "AWS::Region"},
        "COGNITO_USER_POOL_ID": {"Ref": "UserPool"},
        "DATABASE_APP_IAM_ROLE_ARN": {"Fn::GetAtt": "DashboardRole.Arn"},
        # To encrypt the ExternalId of this account's connection row (scan this account).
        "CONTROL_PLANE_KMS_KEY_ARN": {"Fn::GetAtt": "ControlPlaneKey.Arn"},
    }


def test_no_function_carries_a_hosted_only_or_reserved_variable():
    forbidden = {"NODE_ENV", "OPSYBOTS_FRONT_DOOR", "AWS_REGION", "STRIPE_SECRET_KEY_ARN", "OPERATOR_EMAILS",
                 "OPERATOR_SUBS", "SUPPORT_INBOX_EMAIL", "DATABASE_ROLE", "DATABASE_APP_ROLE", "DATABASE_PURGE_ROLE",
                 "OPSYBOTS_EDITION", "INVITE_FROM_EMAIL"}
    for name in FUNCTIONS:
        assert not forbidden & set(env(name)), name
        assert not [k for k in env(name) if "LICENSE" in k], name


def test_each_function_logs_to_its_own_30_day_group():
    for name, group in (("WebFunction", "WebLogGroup"), ("JobsFunction", "JobsLogGroup"), ("InstallFunction", "InstallLogGroup")):
        assert R[name]["Properties"]["LoggingConfig"] == {"LogGroup": {"Ref": group}}
        assert R[group]["Properties"]["RetentionInDays"] == 30
    assert R["WebLogGroup"]["Properties"]["LogGroupName"] == {"Fn::Sub": "/aws/lambda/${ResourcePrefix}-dashboard-web"}


def test_the_jobs_run_every_ten_minutes_without_retries():
    rule = R["JobsSchedule"]["Properties"]
    assert rule["ScheduleExpression"] == "cron(2/10 * * * ? *)"
    assert rule["Targets"] == [{"Id": "jobs", "Arn": {"Fn::GetAtt": "JobsFunction.Arn"}}]
    cfg = R["JobsInvokeConfig"]["Properties"]
    assert (cfg["MaximumRetryAttempts"], cfg["MaximumEventAgeInSeconds"]) == (0, 600)


# ---- the install function's resources (spec 4.6) -------------------------------------------------


def test_the_server_actions_key_resource_never_changes_its_properties():
    # Any change makes a new key, which costs every open tab a reload: nothing may ever be added.
    # DependsOn is not a property, so ordering it after the install function's invoke config is safe.
    key = R["ServerActionsKey"]
    assert key["Type"] == "Custom::OpsybotsServerActionsKey"
    assert key["Properties"] == {"ServiceToken": {"Fn::GetAtt": "InstallFunction.Arn"}, "ServiceTimeout": 960, "KeyFormat": "aes-256-gcm-base64"}
    assert key["DependsOn"] == "InstallInvokeConfig"
    assert set(key) == {"Type", "Properties", "DependsOn"}


def test_the_install_function_is_never_retried_and_never_starts_late():
    # CloudFormation invokes a custom resource's function asynchronously. Lambda's default (two retries,
    # events up to six hours old) would replay a Prepare after an error or a timeout, for example a
    # create's asset copy after the rollback's Delete emptied the bucket.
    assert R["InstallInvokeConfig"]["Type"] == "AWS::Lambda::EventInvokeConfig"
    cfg = R["InstallInvokeConfig"]["Properties"]
    assert cfg == {"FunctionName": {"Ref": "InstallFunction"}, "Qualifier": "$LATEST", "MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60}
    for name in ("ServerActionsKey", "Prepare", "Install"):
        # A run that starts as late as it may still ends inside CloudFormation's wait.
        assert cfg["MaximumEventAgeInSeconds"] + R["InstallFunction"]["Properties"]["Timeout"] <= R[name]["Properties"]["ServiceTimeout"], name
    # The config exists before CloudFormation's first invocation of the function.
    assert "InstallInvokeConfig" in closure("ServerActionsKey")
    assert "InstallInvokeConfig" in closure("Prepare")


def test_prepare_carries_exactly_its_properties_and_runs_before_the_code_changes():
    assert R["Prepare"]["Type"] == "Custom::OpsybotsPrepare"
    assert R["Prepare"]["Properties"] == {
        "ServiceToken": {"Fn::GetAtt": "InstallFunction.Arn"},
        "ServiceTimeout": 960,
        "Version": VERSION_IN_MAP,
        "AssetsBucket": {"Ref": "AssetsBucket"},
        "ThisAccount": {"Fn::If": ["ScansThisAccount", {"ResourcePrefix": PREFIX}, {"Ref": "AWS::NoValue"}]},
    }
    for fn in ("WebFunction", "JobsFunction"):
        assert "Prepare" in R[fn]["DependsOn"], fn


# Every parameter Install does not read by name and that can change, in the Parameters' order.
# ResourcePrefix is left out because it cannot change: it renames the ServiceToken.
SETTINGS = (
    "DomainName", "CertificateArn", "HostedZoneId", "DisableExecuteApiEndpoint", "ReportSenderEmail",
    "AlarmEmail", "EnableWaf", "EnableAgentAccess", "CheckForUpdates", "ArtifactBucket", "PermissionsBoundaryArn",
    "AdditionalSigningProfileArns",
)


def parameters_install_carries(template: dict) -> set:
    """The parameters that appear as a bare {"Ref": <parameter>} as Install's property value, or as an
    element of a property value that is a list; every parameter referenced anywhere inside its ThisAccount
    property; and ScanThisAccount when ThisAccount is present, since turning it off removes the property.
    A reference inside any other Fn::If or an Fn::Sub does not count: it changes the property only in
    the combinations that read it. Inside ThisAccount it does, because ThisAccount exists exactly when
    the scan parameters mean anything."""
    found = set()
    properties = template["Resources"]["Install"]["Properties"]
    for value in properties.values():
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, dict) and set(item) == {"Ref"} and item["Ref"] in template["Parameters"]:
                found.add(item["Ref"])
    if "ThisAccount" in properties:
        found |= parameter_refs(properties["ThisAccount"], template) | {"ScanThisAccount"}
    return found


def test_a_change_to_any_parameter_changes_an_install_property_so_the_smoke_check_always_reruns():
    # Decision 9 (spec 2.3): a health smoke gates every create and update. CloudFormation calls a custom
    # resource on an update only when one of its properties changed, so a parameter that no property
    # carries can be updated without the check. ResourcePrefix is the one exception: it cannot change.
    assert parameters_install_carries(T) == set(T["Parameters"]) - {"ResourcePrefix"}
    assert "ResourcePrefix" not in parameters_install_carries(T)
    assert set(SETTINGS) | {"OrganizationName", "AdminEmail"} | SCAN_PARAMS == set(T["Parameters"]) - {"ResourcePrefix"}


def test_a_new_parameter_that_install_does_not_carry_is_caught():
    # So the check above cannot go vacuous: a parameter added without a place in Settings must fail it.
    broken = copy.deepcopy(T)
    broken["Parameters"]["BrandNewSetting"] = {"Type": "String", "Default": ""}
    assert set(broken["Parameters"]) - {"ResourcePrefix"} - parameters_install_carries(broken) == {"BrandNewSetting"}
    broken["Resources"]["Install"]["Properties"]["Settings"].append({"Ref": "BrandNewSetting"})
    assert set(broken["Parameters"]) - {"ResourcePrefix"} == parameters_install_carries(broken)
    # A reference hidden in an Fn::If is not a direct one.
    hidden = copy.deepcopy(T)
    hidden["Resources"]["Install"]["Properties"]["Settings"] = [{"Fn::If": ["HasAlarmEmail", {"Ref": "AlarmEmail"}, ""]}]
    assert "AlarmEmail" not in parameters_install_carries(hidden)
    # The scan parameters, ScanThisAccount included, are carried only through ThisAccount.
    without = copy.deepcopy(T)
    del without["Resources"]["Install"]["Properties"]["ThisAccount"]
    assert not SCAN_PARAMS & parameters_install_carries(without)


def test_install_runs_last_and_checks_health_through_the_right_address():
    p = R["Install"]["Properties"]
    assert R["Install"]["Type"] == "Custom::OpsybotsInstall"
    assert set(p) == {"ServiceToken", "ServiceTimeout", "Version", "OrganizationName", "AdminEmail",
                      "SmokeUrl", "Settings", "Stage", "DomainMapping", "RedirectMapping", "AliasRecord", "WafAssociation", "Alarms",
                      "SignInAlarm", "FindingsKeyAlert", "AgentAccess", "SignInWaf", "ThisAccount"}
    # Not an ordering property: it makes a change to ANY other parameter change a property, so the smoke
    # check runs on every update (spec 2.3, decision 9). The install function reads only named keys.
    assert p["Settings"] == [{"Ref": name} for name in SETTINGS]
    # These order Install after the stage, and after resources that may not exist (a DependsOn cannot name one).
    assert p["Stage"] == {"Ref": "ApiStage"}
    assert p["DomainMapping"] == {"Fn::If": ["HasDomain", {"Ref": "ApiMapping"}, {"Ref": "AWS::NoValue"}]}
    assert p["RedirectMapping"] == {"Fn::If": ["HasDomain", {"Ref": "RedirectMapping"}, {"Ref": "AWS::NoValue"}]}
    assert p["AliasRecord"] == {"Fn::If": ["HasDomainAndZone", {"Ref": "DnsRecord"}, {"Ref": "AWS::NoValue"}]}
    assert p["WafAssociation"] == {"Fn::If": ["UseWaf", {"Ref": "WebAclAssociation"}, {"Ref": "AWS::NoValue"}]}
    assert p["Alarms"] == {
        "Fn::If": [
            "HasAlarmEmail",
            [{"Ref": "AlarmTopic"}, {"Ref": "JobsErrorsAlarm"}, {"Ref": "JobsHeartbeatAlarm"}, {"Ref": "WebErrorsAlarm"}],
            {"Ref": "AWS::NoValue"},
        ]
    }
    assert p["SignInAlarm"] == {"Fn::If": ["WafAlarm", {"Ref": "WafBlockedAlarm"}, {"Ref": "AWS::NoValue"}]}
    assert p["FindingsKeyAlert"] == {"Fn::If": ["AlertsThisAccount", {"Ref": "FindingsKeyAlertEmail"}, {"Ref": "AWS::NoValue"}]}
    # The two clients and the resource server are upstream of these four.
    assert p["AgentAccess"] == when_agents(
        [{"Ref": "SignInDomain"}, {"Ref": "AgentAppsPolicy"}, {"Ref": "AgentAppsBranding"}, {"Ref": "OpsAgentBranding"}]
    )
    assert p["SignInWaf"] == {"Fn::If": ["AgentAccessWaf", {"Ref": "SignInWafAssociation"}, {"Ref": "AWS::NoValue"}]}
    assert {"WebFunction", "JobsFunction", "JobsSchedule"} <= set(R["Install"]["DependsOn"])
    # The bare address unless it is disabled, and then only with the alias the stack itself wrote,
    # so the check never waits on a DNS name the customer has not created.
    assert p["SmokeUrl"] == {
        "Fn::If": [
            "SmokeThroughDomain",
            {"Fn::Sub": "https://${DomainName}/app/api/health"},
            {"Fn::Sub": "https://${Api}.execute-api.${AWS::Region}.amazonaws.com/app/api/health"},
        ]
    }
    assert T["Conditions"]["SmokeThroughDomain"] == {"Fn::And": [{"Fn::Condition": "DisableEndpoint"}, {"Fn::Condition": "HasDomainAndZone"}]}
    assert R["DnsRecord"]["DependsOn"] == "ApiMapping" and R["ApiMapping"]["DependsOn"] == "ApiStage"


def test_the_dependency_helpers_on_literal_cases():
    # So a bug in a helper cannot make the checks that use it vacuous.
    sub = {"Fn::Sub": ["${AssetsBucket.Arn}/${Api}/${Version}/${!Literal}", {"Version": {"Ref": "UserPool"}, "Database": "x"}]}
    assert refs(sub) == {"AssetsBucket", "Api", "UserPool"}
    assert refs({"Fn::Sub": ["${Database}", {"Database": "a name, not the resource"}]}) == set()
    assert refs({"Fn::Sub": "${Database.Endpoint}:${AWS::Region}:${ResourcePrefix}"}) == {"Database"}
    both_branches = {"Fn::If": ["Database", {"Ref": "Api"}, [{"Fn::GetAtt": ["DnsRecord", "Name"]}, {"Ref": "AWS::NoValue"}]]}
    assert refs(both_branches) == {"Api", "DnsRecord"}  # the condition name is not a resource
    fake = {
        "A": {"Properties": {"X": {"Ref": "B"}}},
        "B": {"DependsOn": "C"},
        "C": {"Properties": {"Y": {"Fn::Sub": "${D.Arn}"}}, "DependsOn": ["F"]},
        "D": {},
        "E": {},
        "F": {},
    }
    assert direct("A", fake) == {"B"} and direct("B", fake) == {"C"}
    assert closure("A", fake) == {"B", "C", "D", "F"} and "E" not in closure("A", fake)
    assert closure("Install") >= {"WebFunction", "Prepare", "InstallFunction", "InstallRole", "UserPool", "ApiStage"}


def test_the_condition_helpers_on_literal_cases():
    params = {"A": "", "B": "set", "Mode": "yes"}
    conditions = ConditionValues({"Conditions": {"HasB": {"Fn::Not": [{"Fn::Equals": [{"Ref": "B"}, ""]}]}, "Both": {"Fn::And": [{"Fn::Condition": "HasB"}, {"Fn::Equals": [{"Ref": "A"}, ""]}]}}}, params)
    assert conditions["HasB"] is True and conditions["Both"] is True
    assert holds({"Fn::Or": [{"Fn::Equals": [{"Ref": "A"}, "x"]}, {"Fn::Equals": [{"Ref": "Mode"}, "yes"]}]}, params) is True
    assert holds({"Fn::Equals": [{"Ref": "A"}, "x"]}, params) is False
    assert holds({"Fn::Contains": [["us-east-1", "eu-west-1"], {"Ref": "AWS::Region"}]}, params) is True
    with pytest.raises(ValueError):
        holds({"Fn::Unknown": []}, params)
    taken = resolve({"K": {"Fn::If": ["HasB", [1, {"Fn::If": ["Both", {"Ref": "AWS::NoValue"}, 2]}, 3], 4]}, "Gone": {"Ref": "AWS::NoValue"}}, conditions)
    assert taken == {"K": [1, 3]}
    assert resolve({"Fn::If": ["Both", {"Ref": "X"}, {"Ref": "Y"}]}, conditions) == {"Ref": "X"}


def test_the_parameter_combinations_the_order_is_checked_under_are_pinned():
    assert set(parameters_read(T)) == {
        "ArtifactBucket", "PermissionsBoundaryArn", "AdditionalSigningProfileArns", "DomainName", "CertificateArn",
        "HostedZoneId", "DisableExecuteApiEndpoint", "ReportSenderEmail", "AlarmEmail", "EnableWaf", "EnableAgentAccess",
        "ScanThisAccount", "ScanRegions", "AgentsResourcePrefix", "AgentsExternalId",
    }
    allowed = combinations(T)
    # The four domain-related parameters (DomainName, CertificateArn, HostedZoneId and
    # DisableExecuteApiEndpoint) allow 7 combinations: no domain (1: no certificate, no zone, the
    # execute-api address left on) or a domain with a certificate or not (2) times no zone, or a zone with
    # the address on or off (3), so 1 + 2 * 3 = 7. The other seven parameters (ArtifactBucket,
    # PermissionsBoundaryArn, AdditionalSigningProfileArns, ReportSenderEmail, AlarmEmail, EnableWaf and
    # EnableAgentAccess) are independent at two values each: 2^7 = 128. 7 * 128 = 896. ScanThisAccount
    # (yes or no) doubles it: 896 * 2 = 1792. The three parameters only ORDER_NEUTRAL_CONDITIONS read (ScanRegions,
    # AgentsResourcePrefix and AgentsExternalId) take "" alone, so they multiply it by 1. A Rules or Conditions change that alters the count must change this
    # number on purpose.
    assert len(allowed) == 1792
    assert {c[name] for c in allowed for name in ("ScanRegions", "AgentsResourcePrefix", "AgentsExternalId")} == {""}
    assert not [c for c in allowed if c["DisableExecuteApiEndpoint"] == "yes" and not (c["DomainName"] and c["HostedZoneId"])]
    assert not [c for c in allowed if (c["CertificateArn"] or c["HostedZoneId"]) and not c["DomainName"]]


def test_install_is_the_last_resource_so_the_welcome_email_is_the_creates_last_act():
    # Install's ensureInstall sends the admin's welcome email, which must be a create's last act: no
    # resource that could still fail may be created after it, whatever the parameters. Nothing depends
    # on Install, no Output reads it, and under every allowed combination of parameters every existing
    # resource is upstream of Install and every reference names a resource that exists.
    assert not [name for name in R if "Install" in direct(name)]
    assert "Install" not in refs(T["Outputs"])
    assert ordering_misses(T) == []


def _alias_record_under_the_smoke_condition(t):
    t["Resources"]["Install"]["Properties"]["AliasRecord"] = {"Fn::If": ["SmokeThroughDomain", {"Ref": "DnsRecord"}, {"Ref": "AWS::NoValue"}]}


def _alarms_under_the_waf_condition(t):
    alarms = t["Resources"]["Install"]["Properties"]["Alarms"]["Fn::If"][1]
    t["Resources"]["Install"]["Properties"]["Alarms"] = {"Fn::If": ["UseWaf", alarms, {"Ref": "AWS::NoValue"}]}


def _a_resource_left_out_of_dependson(t):
    t["Resources"]["Install"]["DependsOn"].remove("ControlPlaneKeyAlias")


def _a_reference_that_may_dangle(t):
    t["Resources"]["Install"]["Properties"]["DomainMapping"] = {"Ref": "ApiMapping"}


def _agent_access_left_out_of_install(t):
    del t["Resources"]["Install"]["Properties"]["AgentAccess"]


def _sign_in_waf_under_the_waf_condition(t):
    t["Resources"]["Install"]["Properties"]["SignInWaf"]["Fn::If"][0] = "UseWaf"


@pytest.mark.parametrize(
    "mutate, expected",
    [
        (_alias_record_under_the_smoke_condition, "DnsRecord exists but Install does not wait for it"),
        (_alarms_under_the_waf_condition, "JobsErrorsAlarm exists but Install does not wait for it"),
        (_a_resource_left_out_of_dependson, "ControlPlaneKeyAlias exists but Install does not wait for it"),
        (_a_reference_that_may_dangle, "Install waits for ApiMapping, which does not exist"),
        (_agent_access_left_out_of_install, "AgentAppsPolicy exists but Install does not wait for it"),
        (_sign_in_waf_under_the_waf_condition, "Install waits for SignInWafAssociation, which does not exist"),
    ],
    ids=["alias-record-under-the-smoke-condition", "alarms-under-the-waf-condition", "left-out-of-dependson", "reference-that-may-dangle",
         "agent-access-left-out-of-install", "sign-in-waf-under-the-waf-condition"],
)
def test_the_order_check_catches_a_template_that_breaks_it(mutate, expected):
    # The check is only worth having if it fails on the mistakes it exists for. Each case mutates a copy.
    broken = copy.deepcopy(T)
    mutate(broken)
    misses = ordering_misses(broken)
    assert any(expected in miss for miss in misses), misses[:5]


def test_every_custom_resource_waits_just_longer_than_the_install_function():
    for name in ("ServerActionsKey", "Prepare", "Install"):
        assert R[name]["Properties"]["ServiceTimeout"] == R["InstallFunction"]["Properties"]["Timeout"] + 60


# ---- the front door's must-nots (spec 4.8) --------------------------------------------------------


def test_the_web_function_is_reachable_only_through_this_apis_stage():
    perms = [p["Properties"] for p in of_type("AWS::Lambda::Permission").values() if p["Properties"]["FunctionName"] == {"Ref": "WebFunction"}]
    assert perms == [{
        "FunctionName": {"Ref": "WebFunction"},
        "Action": "lambda:InvokeFunction",
        "Principal": "apigateway.amazonaws.com",
        "SourceArn": {"Fn::Sub": "arn:aws:execute-api:${AWS::Region}:${AWS::AccountId}:${Api}/app/*/*"},
    }]
    assert not of_type("AWS::Lambda::Url")
    # The set, not only the permissions that name the web function literally: no other way in.
    assert set(of_type("AWS::Lambda::Permission")) == {"WebInvokePermission", "JobsSchedulePermission"}


def test_the_api_streams_and_neither_caches_compresses_nor_logs_requests():
    api = R["Api"]["Properties"]
    assert api["BinaryMediaTypes"] == ["*/*"] and api["EndpointConfiguration"] == {"Types": ["REGIONAL"]}
    assert api["DisableExecuteApiEndpoint"] == {"Fn::If": ["DisableEndpoint", True, False]}
    assert "MinimumCompressionSize" not in api
    assert set(of_type("AWS::ApiGateway::Stage")) == {"ApiStage", "RedirectStage"}
    assert R["ApiStage"]["Properties"]["StageName"] == "app"
    for stage in ("ApiStage", "RedirectStage"):
        assert not {"CacheClusterEnabled", "AccessLogSetting", "TracingEnabled"} & set(R[stage]["Properties"]), stage
    # Method settings are also where caching, execution logging and data tracing are turned on, so the
    # one entry is pinned whole: it slows a looping agent and does nothing else.
    assert R["ApiStage"]["Properties"]["MethodSettings"] == [
        {"ResourcePath": "/~1mcp", "HttpMethod": "POST", "ThrottlingRateLimit": 10, "ThrottlingBurstLimit": 20}
    ]
    assert "MethodSettings" not in R["RedirectStage"]["Properties"]
    for method in ("RootAny", "ProxyAny", "McpAny"):
        i = R[method]["Properties"]["Integration"]
        assert i["Type"] == "AWS_PROXY" and i["ResponseTransferMode"] == "STREAM" and i["TimeoutInMillis"] == 60000
        assert i["Uri"] == {"Fn::Sub": "arn:aws:apigateway:${AWS::Region}:lambda:path/2021-11-15/functions/${WebFunction.Arn}/response-streaming-invocations"}


def test_static_files_and_every_error_carry_the_security_headers():
    for method, prefix in (("StaticGet", "_next/static"), ("BrandGet", "brand")):
        i = R[method]["Properties"]["Integration"]
        assert i["Uri"] == {"Fn::Sub": f"arn:aws:apigateway:${{AWS::Region}}:s3:path/${{AssetsBucket}}/{prefix}/{{object}}"}
        assert i["Credentials"] == {"Fn::GetAtt": "AssetsReadRole.Arn"}
        responses = {r["StatusCode"]: r["ResponseParameters"] for r in i["IntegrationResponses"]}
        assert set(responses) == {"200", "404", "500"}
        for status, params in responses.items():
            for header, value in SECURITY_HEADERS.items():
                assert params[f"method.response.header.{header}"] == f"'{value}'", (method, status, header)
    for method in ("RedirectRootAny", "RedirectProxyAny"):
        [response] = R[method]["Properties"]["Integration"]["IntegrationResponses"]
        for header, value in SECURITY_HEADERS.items():
            assert response["ResponseParameters"][f"method.response.header.{header}"] == f"'{value}'", (method, header)
    assert set(of_type("AWS::ApiGateway::GatewayResponse")) == {
        "GatewayResponse4xx", "GatewayResponse5xx", "GatewayResponseUnauthorized",
        "RedirectGatewayResponse4xx", "RedirectGatewayResponse5xx",
    }
    for gw in of_type("AWS::ApiGateway::GatewayResponse"):
        params = R[gw]["Properties"]["ResponseParameters"]
        for header, value in SECURITY_HEADERS.items():
            assert params[f"gatewayresponse.header.{header}"] == f"'{value}'", (gw, header)
    block = R["WebAcl"]["Properties"]["Rules"][0]["Action"]["Block"]["CustomResponse"]
    sent = {h["Name"]: h["Value"] for h in block["ResponseHeaders"]}
    assert sent == SECURITY_HEADERS | {"Retry-After": "300"} and block["ResponseCode"] == 429


def test_a_deployment_follows_every_method_and_response_it_serves():
    # Built from the template, not typed here: a method, authorizer or gateway response added later and left
    # out of the deployments' DependsOn would deploy a stage without it, so it must fail this test.
    def serves(api: str) -> set:
        kinds = ("AWS::ApiGateway::Method", "AWS::ApiGateway::Authorizer", "AWS::ApiGateway::GatewayResponse")
        return {n for n, r in R.items() if r["Type"] in kinds and r["Properties"]["RestApiId"] == {"Ref": api}}

    app = serves("Api") | {"WebInvokePermission"}
    assert {"RootAny", "ProxyAny", "StaticGet", "BrandGet", "GatewayResponse4xx", "GatewayResponse5xx",
            "McpAny", "McpAuthorizer", "GatewayResponseUnauthorized"} <= app  # not vacuous
    for d in (DEPLOYMENT, f"{DEPLOYMENT}Closed"):
        assert set(R[d]["DependsOn"]) == app
    redirect = serves("RedirectApi")
    assert redirect == {"RedirectRootAny", "RedirectProxyAny", "RedirectGatewayResponse4xx", "RedirectGatewayResponse5xx"}
    [d] = [n for n, r in of_type("AWS::ApiGateway::Deployment").items() if r["Properties"]["RestApiId"] == {"Ref": "RedirectApi"}]
    assert set(R[d]["DependsOn"]) == redirect


def test_a_missing_asset_answers_404_because_of_the_mapping_not_the_list_grant():
    # AssetsReadRole's comment says the 4xx to 404 mapping is what guarantees the 404 (S3's implicit
    # ListBucket check on a GET may not carry s3:prefix), so pin the mapping the comment relies on.
    for method in ("StaticGet", "BrandGet"):
        by_status = {r["StatusCode"]: r for r in R[method]["Properties"]["Integration"]["IntegrationResponses"]}
        assert by_status["404"]["SelectionPattern"] == "4\\d{2}", method
        assert by_status["500"]["SelectionPattern"] == "5\\d{2}", method


# ---- the bare domain (#855) ---------------------------------------------------------------------
#
# The dashboard is mapped at /app, so before this a person who typed the bare domain got API Gateway's
# raw 403 {"message":"Forbidden"}. A base path mapping with no path is API Gateway's catch-all for any
# request no other mapping matches, so the domain's root and every path outside /app reach a second
# REST API whose only answer is a redirect to /app. It exists only with a domain: the execute-api
# address's root cannot be mapped.

ON_REDIRECT = {"Ref": "RedirectApi"}
REDIRECT_LOCATION = "'/app'"


def redirect_methods() -> dict:
    return {n: r["Properties"] for n, r in of_type("AWS::ApiGateway::Method").items() if r["Properties"]["RestApiId"] == ON_REDIRECT}


def test_the_bare_domain_and_every_path_outside_app_reach_the_redirect_api():
    assert R["ApiMapping"]["Properties"]["BasePath"] == "app"
    assert set(of_type("AWS::ApiGateway::BasePathMapping")) == {"ApiMapping", "RedirectMapping"}
    mapping = R["RedirectMapping"]
    assert mapping["Condition"] == "HasDomain"
    # No BasePath: the empty mapping, which takes every request the app mapping does not.
    assert mapping["Properties"] == {"DomainName": {"Ref": "ApiDomain"}, "RestApiId": ON_REDIRECT, "Stage": {"Ref": "RedirectStage"}}
    # A {proxy+} resource does not match the root, so the root needs its own method.
    proxy = R["RedirectProxyResource"]["Properties"]
    assert proxy == {"RestApiId": ON_REDIRECT, "ParentId": {"Fn::GetAtt": "RedirectApi.RootResourceId"}, "PathPart": "{proxy+}"}
    on = sorted(json.dumps(m["ResourceId"], sort_keys=True) for m in redirect_methods().values())
    assert on == sorted(json.dumps(x, sort_keys=True) for x in ({"Fn::GetAtt": "RedirectApi.RootResourceId"}, {"Ref": "RedirectProxyResource"}))


def test_every_request_without_a_body_of_another_type_is_redirected_to_app():
    # Measured on a throwaway API (#855): with no request template, MOCK answered every request 500;
    # with a JSON template and passthrough on, a form or text body reached MOCK unmapped and answered
    # 500. With passthrough off, a request with no body or a JSON body (every GET, HEAD and OPTIONS)
    # gets the 302, and a body of another type gets a 415 that carries the security headers.
    methods = redirect_methods()
    assert set(methods) == {"RedirectRootAny", "RedirectProxyAny"}
    for name, m in methods.items():
        assert m["HttpMethod"] == "ANY" and m["AuthorizationType"] == "NONE" and "ApiKeyRequired" not in m, name
        i = m["Integration"]
        assert i["Type"] == "MOCK" and "Uri" not in i and "Credentials" not in i, name
        assert i["RequestTemplates"] == {"application/json": '{"statusCode": 302}'} and i["PassthroughBehavior"] == "NEVER", name
        # One response and no SelectionPattern: it is the default, so no outcome goes unanswered.
        [response] = i["IntegrationResponses"]
        assert response["StatusCode"] == "302" and "SelectionPattern" not in response, name
        assert response["ResponseParameters"]["method.response.header.Location"] == REDIRECT_LOCATION, name
        [declared] = m["MethodResponses"]
        assert declared["StatusCode"] == "302", name
        assert declared["ResponseParameters"] == {k: True for k in response["ResponseParameters"]}, name


def test_the_redirect_api_answers_only_through_the_domain():
    api = R["RedirectApi"]
    assert api["Condition"] == "HasDomain"
    assert api["Properties"]["EndpointConfiguration"] == {"Types": ["REGIONAL"]}
    # Its own execute-api address would only redirect to a path that does not exist there.
    assert api["Properties"]["DisableExecuteApiEndpoint"] is True
    stage = R["RedirectStage"]["Properties"]
    assert stage["RestApiId"] == ON_REDIRECT and R["RedirectStage"]["Condition"] == "HasDomain"


SERVED_TYPES = ("AWS::ApiGateway::Resource", "AWS::ApiGateway::Method", "AWS::ApiGateway::GatewayResponse")


def redirect_digest(resources: dict) -> str:
    """The first 8 hex digits of a SHA-256 over the redirect API and everything on it its deployment serves."""
    served = {
        name: r for name, r in resources.items()
        if name == "RedirectApi" or (r["Type"] in SERVED_TYPES and r["Properties"].get("RestApiId") == ON_REDIRECT)
    }
    return hashlib.sha256(json.dumps(served, sort_keys=True).encode()).hexdigest()[:8]


def stray_api_references(resources: dict) -> dict:
    """Resources that name an API other than by {"Ref": "Api"} or {"Ref": "RedirectApi"}, name -> what they name."""
    plain = ({"Ref": "Api"}, {"Ref": "RedirectApi"})
    named = {n: r["Properties"]["RestApiId"] for n, r in resources.items() if "RestApiId" in r.get("Properties", {})}
    return {n: v for n, v in named.items() if v not in plain}


def test_every_api_gateway_resource_names_its_api_by_a_plain_ref():
    # The tests here find each API's methods, responses and deployments, and the redirect's digest finds
    # what it covers, by {"Ref": <api>}. A resource naming its API another way (!GetAtt RedirectApi.RestApiId
    # is valid) would slip past all of them, so none may.
    assert stray_api_references(R) == {}
    changed = copy.deepcopy(R)
    changed["RedirectRootAny"]["Properties"]["RestApiId"] = {"Fn::GetAtt": "RedirectApi.RestApiId"}
    assert stray_api_references(changed) == {"RedirectRootAny": {"Fn::GetAtt": "RedirectApi.RestApiId"}}
    # And the redirect API carries only types the digest or the deployment accounts for: a validator, model
    # or authorizer added to it must be added to SERVED_TYPES first.
    on_redirect = {r["Type"] for r in R.values() if r.get("Properties", {}).get("RestApiId") == ON_REDIRECT}
    assert on_redirect <= set(SERVED_TYPES) | {"AWS::ApiGateway::Deployment", "AWS::ApiGateway::Stage", "AWS::ApiGateway::BasePathMapping"}


def test_the_redirect_deployment_is_renamed_whenever_what_it_serves_changes():
    # API Gateway serves a change only through a new deployment, and CloudFormation creates one only for a
    # new logical id. The dashboard API's id changes every release; this one ends with a digest of what
    # it serves instead, so editing the redirect fails here until the id names the new digest.
    [name] = [n for n, r in of_type("AWS::ApiGateway::Deployment").items() if r["Properties"]["RestApiId"] == ON_REDIRECT]
    want = f"RedirectDeployment{redirect_digest(R)}"
    assert name == want, f"rename {name} to {want} (and the stage's DeploymentId) so the stage redeploys"
    assert R["RedirectStage"]["Properties"]["DeploymentId"] == {"Ref": name}
    assert R[name]["Condition"] == "HasDomain"
    # The digest covers the redirect's answer, so it is not vacuous.
    changed = copy.deepcopy(R)
    changed["RedirectRootAny"]["Properties"]["Integration"]["IntegrationResponses"][0]["ResponseParameters"][
        "method.response.header.Location"] = "'/elsewhere'"
    assert redirect_digest(changed) != redirect_digest(R)


def test_the_waf_rate_limits_sign_in_as_hosted_does():
    acl = R["WebAcl"]
    assert acl["Condition"] == "UseWaf" and acl["Properties"]["Scope"] == "REGIONAL"
    rate = acl["Properties"]["Rules"][0]["Statement"]["RateBasedStatement"]
    assert (rate["Limit"], rate["EvaluationWindowSec"], rate["AggregateKeyType"]) == (100, 300, "IP")
    matches = [s["ByteMatchStatement"] for s in rate["ScopeDownStatement"]["OrStatement"]["Statements"]]
    # The dashboard's sign-in page, then the paths Cognito's own page posts a password or a reset to
    # (/login, /forgotPassword and /confirmForgotPassword), in lower case because LOWERCASE runs first.
    assert [m["SearchString"] for m in matches] == ["/app/login", "/login", "/forgotpassword", "/confirmforgotpassword"]
    for match in matches:
        assert match["PositionalConstraint"] == "STARTS_WITH", match
        assert match["TextTransformations"] == [
            {"Priority": 0, "Type": "URL_DECODE"}, {"Priority": 1, "Type": "NORMALIZE_PATH"}, {"Priority": 2, "Type": "LOWERCASE"}
        ], match


def rules_that_reach_past_the_sign_in_paths(acl: dict) -> list:
    """What in a web ACL's rules could count a request that is not a sign-in page's: a statement other
    than a rate rule narrowed by an OrStatement, or a branch of it that matches anything but a path."""
    found = []
    for rule in acl["Properties"]["Rules"]:
        narrowed = rule["Statement"].get("RateBasedStatement", {}).get("ScopeDownStatement", {})
        if set(narrowed) != {"OrStatement"}:
            found.append(f"{rule['Name']}: no OrStatement")
            continue
        for i, branch in enumerate(narrowed["OrStatement"]["Statements"]):
            match = branch.get("ByteMatchStatement", {})
            # "/" alone is every path, and it is the path of every Cognito API call.
            if match.get("FieldToMatch") != {"UriPath": {}} or not re.fullmatch(r"/[a-z/]+", match.get("SearchString", "")):
                found.append(f"{rule['Name']}: branch {i}")
    return found


def test_the_waf_never_counts_the_dashboards_own_cognito_calls():
    # With agent access on, the web ACL is on the user pool too, so it sees the API calls the dashboard
    # makes to sign every person in. They come from a few addresses: a rule that counted them would lock
    # everyone out. Their path is "/", so a rule that counts only the sign-in pages' paths never does.
    assert rules_that_reach_past_the_sign_in_paths(R["WebAcl"]) == []


def test_the_waf_path_check_catches_a_rule_that_counts_every_request():
    def broken(change) -> list:
        acl = copy.deepcopy(R["WebAcl"])
        change(acl["Properties"]["Rules"][0]["Statement"]["RateBasedStatement"])
        return rules_that_reach_past_the_sign_in_paths(acl)

    def branches(rate: dict) -> list:
        return rate["ScopeDownStatement"]["OrStatement"]["Statements"]

    assert broken(lambda rate: rate.pop("ScopeDownStatement")) == ["rate-limit-sign-in: no OrStatement"]
    assert broken(lambda rate: branches(rate)[1]["ByteMatchStatement"].update(SearchString="/")) == ["rate-limit-sign-in: branch 1"]
    assert broken(lambda rate: branches(rate)[2]["ByteMatchStatement"].update(FieldToMatch={"Method": {}})) == ["rate-limit-sign-in: branch 2"]
    assert broken(lambda rate: branches(rate).append({"GeoMatchStatement": {"CountryCodes": ["US"]}})) == ["rate-limit-sign-in: branch 4"]


def test_the_waf_description_is_edge_defense_in_depth_not_per_attacker_signin():
    # The edge rule is a flood control. The dashboard limits its own page and Cognito limits its own, so the
    # description must not read as THE per-attacker sign-in control, or the install guide would overclaim it.
    assert R["WebAcl"]["Properties"]["Description"] == (
        "Edge rate limit for direct floods of the sign-in pages. Defense in depth. "
        "The app and Cognito each enforce their own sign-in limits."
    )


# ---- database, keys, Cognito (spec 4.9 and 2.4, J1) ------------------------------------------------------


def test_the_database_and_its_key_survive_an_uninstall_but_not_a_failed_create():
    for name in ("Database", "ControlPlaneKey"):
        assert R[name]["DeletionPolicy"] == "RetainExceptOnCreate", name
        assert R[name]["UpdateReplacePolicy"] == "Retain", name
    assert R["Database"]["Properties"]["DeletionProtectionEnabled"] is False
    assert R["ControlPlaneKey"]["Properties"]["EnableKeyRotation"] is True


def test_the_user_pool_is_admin_only_case_insensitive_and_uses_cognitos_own_sender():
    p = R["UserPool"]["Properties"]
    assert p["AdminCreateUserConfig"]["AllowAdminCreateUserOnly"] is True
    assert p["UsernameAttributes"] == ["email"] and p["AutoVerifiedAttributes"] == ["email"]
    assert p["UsernameConfiguration"] == {"CaseSensitive": False}
    assert p["EmailConfiguration"] == {"EmailSendingAccount": "COGNITO_DEFAULT"}
    assert p["DeletionProtection"] == "INACTIVE"
    assert p["MfaConfiguration"] == "OPTIONAL" and p["EnabledMfas"] == ["SOFTWARE_TOKEN_MFA"]
    # No reset by email, with agent access on or off: a mailbox alone must not be enough to set a password.
    assert p["AccountRecoverySetting"] == {"RecoveryMechanisms": [{"Name": "admin_only", "Priority": 1}]}
    pw = p["Policies"]["PasswordPolicy"]
    assert (pw["MinimumLength"], pw["RequireUppercase"], pw["RequireLowercase"], pw["RequireNumbers"], pw["TemporaryPasswordValidityDays"]) == (12, True, True, True, 7)
    client = R["UserPoolClient"]["Properties"]
    assert client["GenerateSecret"] is True
    assert client["ExplicitAuthFlows"] == ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
    assert client["PreventUserExistenceErrors"] == "ENABLED"
    assert "Name" not in R["CognitoClientSecret"]["Properties"]  # CloudFormation names it: a fixed name stays reserved for 30 days after a delete
    assert R["CognitoClientSecret"]["Properties"]["SecretString"] == {"Fn::GetAtt": "UserPoolClient.ClientSecret"}


def test_the_emails_cognito_sends_carry_the_address_and_what_cognito_fills_in():
    # What they look like is tools/dashboard/lib/email/cognito-messages.test.ts, which holds both to the
    # dashboard's shared email layout.
    p = R["UserPool"]["Properties"]
    invite, verify = p["AdminCreateUserConfig"]["InviteMessageTemplate"], p["VerificationMessageTemplate"]
    assert invite["EmailSubject"] == "Your OpsyBots dashboard login"
    assert verify["EmailSubject"] == "Your OpsyBots verification code"
    for message, wanted in ((invite["EmailMessage"], ("{username}", "7 days")), (verify["EmailMessage"], ())):
        text, values = message["Fn::Sub"]
        assert text.count("{####}") == 1 and all(w in text for w in wanted)
        assert '"${DashboardUrl}/login"' in text and set(re.findall(r"\$\{(\w+)\}", text)) == {"DashboardUrl"}
        # The same address the functions are given, so the link and the logo open on this install.
        assert values == {"DashboardUrl": R["WebFunction"]["Properties"]["Environment"]["Variables"]["APP_BASE_URL"]}
        # Cognito's limit is 20,000 characters, counted after the address is filled in.
        assert len(text) < 10_000


# ---- agent access: people connect their own AI agents ------------------------------------------------

ALWAYS = {"McpResource", "McpAuthorizer", "McpAny", "GatewayResponseUnauthorized"}
WHEN_ON = {"SignInDomain", "McpResourceServer", "AgentAppsClient", "OpsAgentClient", "AgentAppsPolicy",
           "AgentAppsBranding", "OpsAgentBranding"}


def test_agent_access_is_off_by_default_and_only_its_cognito_half_is_conditional():
    p = T["Parameters"]["EnableAgentAccess"]
    assert p["Default"] == "no" and p["AllowedValues"] == ["no", "yes"]
    assert T["Conditions"]["AgentAccess"] == {"Fn::Equals": [{"Ref": "EnableAgentAccess"}, "yes"]}
    assert not [n for n in ALWAYS if "Condition" in R[n]]
    assert {n for n, r in R.items() if r.get("Condition") == "AgentAccess"} == WHEN_ON
    assert R["SignInWafAssociation"]["Condition"] == "AgentAccessWaf"
    # A deployment is a snapshot: anything in the gateway that depended on the switch would not
    # change when it is turned on between releases.
    for name in ALWAYS | {"ApiStage", DEPLOYMENT, f"{DEPLOYMENT}Closed"}:
        assert "AgentAccess" not in json.dumps(R[name]), name


def test_agent_access_has_a_parameter_group_of_its_own():
    groups = [(g["Label"]["default"], g["Parameters"]) for g in T["Metadata"]["AWS::CloudFormation::Interface"]["ParameterGroups"]]
    at = [label for label, _ in groups].index("Email, alarms and sign-in protection (optional)")
    assert groups[at + 1] == ("Access for your own AI agents (optional)", ["EnableAgentAccess"])


def test_update_checks_are_on_by_default_and_the_setting_has_a_group_of_its_own():
    p = T["Parameters"]["CheckForUpdates"]
    assert p["Default"] == "yes" and p["AllowedValues"] == ["yes", "no"]
    groups = [(g["Label"]["default"], g["Parameters"]) for g in T["Metadata"]["AWS::CloudFormation::Interface"]["ParameterGroups"]]
    at = [label for label, _ in groups].index("Access for your own AI agents (optional)")
    assert groups[at + 1] == ("Updates (optional)", ["CheckForUpdates"])
    # It changes what two functions do, never which resources exist.
    assert "CheckForUpdates" not in json.dumps(T["Conditions"]) + json.dumps(T["Rules"])


def test_the_gateway_the_scope_and_the_web_function_agree_on_one_address():
    [issuer] = R["McpAuthorizer"]["Properties"]["JwtConfiguration"]["Issuers"]
    identifier = R["McpResourceServer"]["Properties"]["Identifier"]
    assert issuer["Audiences"] == [identifier] == [MCP_URL]
    assert env("WebFunction")["OPSYBOTS_MCP_URL"] == {"Fn::If": ["AgentAccess", MCP_URL, {"Ref": "AWS::NoValue"}]}
    # A scope is the resource server's identifier, a slash and the scope's name.
    assert R["McpResourceServer"]["Properties"]["Scopes"] == [{"ScopeName": "findings.read", "ScopeDescription": "Read findings"}]
    assert R["McpAny"]["Properties"]["AuthorizationScopes"] == [MCP_SCOPE]
    for client in ("AgentAppsClient", "OpsAgentClient"):
        assert R[client]["Properties"]["AllowedOAuthScopes"] == [MCP_SCOPE], client


def test_the_gateway_checks_an_agents_token_and_hands_the_call_to_the_web_function():
    root = {"Fn::GetAtt": "Api.RootResourceId"}
    assert R["McpResource"]["Properties"] == {"RestApiId": {"Ref": "Api"}, "ParentId": root, "PathPart": "mcp"}
    authorizer = R["McpAuthorizer"]["Properties"]
    assert authorizer["Type"] == "JWT" and authorizer["IdentitySource"] == "method.request.header.Authorization"
    assert authorizer["JwtConfiguration"] == {
        "DefaultAlgorithms": ["RS256"],
        "Issuers": [{"Issuer": {"Fn::Sub": "https://cognito-idp.${AWS::Region}.amazonaws.com/${UserPool}"}, "Audiences": [MCP_URL]}],
    }
    assert R["McpAny"]["Properties"] == {
        "RestApiId": {"Ref": "Api"},
        "ResourceId": {"Ref": "McpResource"},
        "HttpMethod": "ANY",
        "AuthorizationType": "JWT",
        "AuthorizerId": {"Fn::GetAtt": "McpAuthorizer.AuthorizerId"},
        "AuthorizationScopes": [MCP_SCOPE],
        "Integration": R["ProxyAny"]["Properties"]["Integration"],
    }


def test_the_401_tells_an_agent_where_to_sign_in_at_either_address():
    p = R["GatewayResponseUnauthorized"]["Properties"]
    assert (p["RestApiId"], p["ResponseType"], p["StatusCode"]) == ({"Ref": "Api"}, "UNAUTHORIZED", "401")
    # Written out whole, because an agent parses this text: single quotes make it a static value to API Gateway.
    closed = (
        "'Bearer resource_metadata=\"https://${DomainName}/app/.well-known/oauth-protected-resource\", "
        "scope=\"https://${DomainName}/app/mcp/findings.read\"'"
    )
    kept = closed.replace("${DomainName}", "${Api}.execute-api.${AWS::Region}.amazonaws.com")
    assert p["ResponseParameters"]["gatewayresponse.header.WWW-Authenticate"] == {
        "Fn::If": ["DisableEndpoint", {"Fn::Sub": closed}, {"Fn::Sub": kept}]
    }


def agent_client(name: str, secret: bool, refresh_days: int, callbacks: list) -> dict:
    return {
        "UserPoolId": {"Ref": "UserPool"},
        "ClientName": {"Fn::Sub": f"${{ResourcePrefix}}-dashboard-{name}"},
        "GenerateSecret": secret,
        "AllowedOAuthFlowsUserPoolClient": True,
        "AllowedOAuthFlows": ["code"],
        "AllowedOAuthScopes": [MCP_SCOPE],
        "CallbackURLs": callbacks,
        "SupportedIdentityProviders": ["COGNITO"],
        # Left out, it would allow ALLOW_REFRESH_TOKEN_AUTH, which Cognito refuses beside rotation. This
        # one needs AWS credentials to use, so it opens nothing.
        "ExplicitAuthFlows": ["ALLOW_ADMIN_USER_PASSWORD_AUTH"],
        "PreventUserExistenceErrors": "ENABLED",
        "EnableTokenRevocation": True,
        "AccessTokenValidity": 1,
        "RefreshTokenValidity": refresh_days,
        "TokenValidityUnits": {"AccessToken": "hours", "RefreshToken": "days"},
        "RefreshTokenRotation": {"Feature": "ENABLED", "RetryGracePeriodSeconds": 60},
    }


# Where AWS runs Ops Agent, which is more places than an install can live. GovCloud is left out: it is a
# separate partition, and OpsyBots is not offered there.
OPS_AGENT_REGIONS = [
    "us-east-1", "us-west-2", "eu-west-1", "eu-central-1", "ap-southeast-2", "ap-northeast-1",
    "us-east-2", "ca-central-1", "sa-east-1", "ap-south-1", "ap-southeast-1", "ap-northeast-2",
    "eu-west-2", "eu-west-3", "eu-north-1",
]


def test_the_two_agent_clients_are_exactly_these():
    assert R["AgentAppsClient"]["Properties"] == agent_client(
        "agent-apps", False, 30, ["http://localhost/callback", "http://127.0.0.1/callback", "cursor://anysphere.cursor-mcp/oauth/callback"]
    )
    assert R["OpsAgentClient"]["Properties"] == agent_client(
        "ops-agent", True, 365, [f"https://api.prod.cp.aidevops.{region}.api.aws/v1/register/mcpserver/callback" for region in OPS_AGENT_REGIONS]
    )
    # Cognito refuses a client that names a scope before the scope exists, and the name alone orders nothing.
    for client in ("AgentAppsClient", "OpsAgentClient"):
        assert R[client]["DependsOn"] == "McpResourceServer", client


def test_every_clients_tokens_can_be_revoked():
    # Signing out of the dashboard revokes its refresh token, which Cognito refuses on a client without this.
    clients = of_type("AWS::Cognito::UserPoolClient")
    assert set(clients) == {"UserPoolClient", "AgentAppsClient", "OpsAgentClient"}
    for name, client in clients.items():
        assert client["Properties"]["EnableTokenRevocation"] is True, name


def test_only_the_listed_apps_may_ask_a_person_to_sign_in():
    assert R["AgentAppsPolicy"]["Type"] == "AWS::Cognito::CIMDPolicy"
    assert R["AgentAppsPolicy"]["Properties"] == {
        "UserPoolId": {"Ref": "UserPool"},
        "ClientId": {"Ref": "AgentAppsClient"},
        "PolicyName": "agent-apps",
        "URLPatterns": [
            "https://claude.ai/oauth/claude-code-client-metadata",
            "https://claude.ai/oauth/mcp-oauth-client-metadata",
            "https://vscode.dev/oauth/client-metadata.json",
            "https://chatgpt.com/oauth/codex/client.json",
            "https://chatgpt.com/oauth/codex/*/client.json",
        ],
    }
    # Open registration would let anyone on the internet add an app to the pool.
    assert "DcrConfiguration" not in R["UserPool"]["Properties"]


def from_api_id(expr, api_id: str):
    """Evaluate the functions SignInDomain's prefix uses, for one REST API's ID."""
    if isinstance(expr, str):
        return expr
    if expr == {"Ref": "Api"}:
        return api_id
    [(fn, arg)] = expr.items()
    if fn == "Fn::Split":
        return from_api_id(arg[1], api_id).split(arg[0])
    if fn == "Fn::Join":
        return arg[0].join(from_api_id(arg[1], api_id))
    if fn == "Fn::Sub":
        text, variables = arg
        return _SUB_NAME.sub(lambda m: from_api_id(variables[m.group(1)], api_id), text)
    raise ValueError(f"cannot evaluate the function {fn}")


def test_the_sign_in_pages_address_comes_from_the_apis_id():
    p = R["SignInDomain"]["Properties"]
    assert p["UserPoolId"] == {"Ref": "UserPool"} and p["ManagedLoginVersion"] == 2
    assert p["Domain"] == {"Fn::Sub": ["opsybots-${ApiId}", {"ApiId": {"Fn::Join": ["0", {"Fn::Split": ["aws", {"Ref": "Api"}]}]}}]}
    assert from_api_id(p["Domain"], "a1b2c3d4e5") == "opsybots-a1b2c3d4e5"
    # Cognito refuses a prefix that holds "aws", which a REST API's ID can.
    for api_id, prefix in (
        ("aws1b2c3d4", "opsybots-01b2c3d4"), ("a1baws2c3d", "opsybots-a1b02c3d"), ("a1b2c3daws", "opsybots-a1b2c3d0"),
        ("awsawsaws1", "opsybots-0001"), ("aawsws1b2c", "opsybots-a0ws1b2c"),
    ):
        made = from_api_id(p["Domain"], api_id)
        assert made == prefix and "aws" not in made, api_id
        assert re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", made), api_id


def test_the_public_sign_in_address_holds_no_part_of_the_stacks_id():
    # The end of the stack's ID is the default ExternalId of this account's scanning role (EXTERNAL_ID).
    assert {"Ref": "AWS::StackId"} in list(dicts(EXTERNAL_ID))
    assert "AWS::StackId" not in json.dumps(R["SignInDomain"])


def test_each_agent_client_has_a_sign_in_page():
    # Cognito serves "Login pages unavailable" for a client without branding of its own.
    brandings = {n: r["Properties"] for n, r in of_type("AWS::Cognito::ManagedLoginBranding").items()}
    assert brandings == {
        "AgentAppsBranding": {"UserPoolId": {"Ref": "UserPool"}, "ClientId": {"Ref": "AgentAppsClient"}, "UseCognitoProvidedValues": True},
        "OpsAgentBranding": {"UserPoolId": {"Ref": "UserPool"}, "ClientId": {"Ref": "OpsAgentClient"}, "UseCognitoProvidedValues": True},
    }


def test_the_waf_protects_the_sign_in_page_when_both_are_on():
    assert T["Conditions"]["AgentAccessWaf"] == {"Fn::And": [{"Fn::Condition": "UseWaf"}, {"Fn::Condition": "AgentAccess"}]}
    association = R["SignInWafAssociation"]
    assert association["Type"] == "AWS::WAFv2::WebACLAssociation" and association["DependsOn"] == "WebAclAssociation"
    assert association["Properties"] == {"ResourceArn": {"Fn::GetAtt": "UserPool.Arn"}, "WebACLArn": {"Fn::GetAtt": "WebAcl.Arn"}}


def test_turning_agent_access_on_creates_its_resources_before_the_welcome_email():
    # ordering_misses proves this for every combination; this names the resources, so it cannot pass
    # because none of them exists.
    assert WHEN_ON | ALWAYS | {"SignInWafAssociation"} <= closure("Install")


# ---- IAM (spec 4.10) ------------------------------------------------------------------


def test_every_role_takes_the_boundary_and_has_no_path():
    for name, role in of_type("AWS::IAM::Role").items():
        assert role["Properties"]["PermissionsBoundary"] == BOUNDARY, name
        assert "Path" not in role["Properties"], name
    assert set(of_type("AWS::IAM::Role")) == {"DashboardRole", "InstallRole", "AssetsReadRole"}


# Where the dashboard's own Bedrock model ids and geographies are defined. The role must grant exactly
# what this code can invoke, so the test reads them from the source text, not from a copy typed here.
BRIEF_NARRATIVE = REPO / "tools" / "dashboard" / "lib" / "brief-narrative.ts"


def dashboard_models_and_geographies(source: str) -> tuple:
    """(model ids in TIER_BASE_MODELS, the distinct geography values of REGION_TO_GEO), parsed from the
    dashboard's brief-narrative.ts. Both are sorted and must be non-empty."""
    models_block = re.search(r"const TIER_BASE_MODELS[^=]*=\s*\{(.*?)\};", source, re.S)
    geos_block = re.search(r"const REGION_TO_GEO[^=]*=\s*\{(.*?)\};", source, re.S)
    assert models_block and geos_block, "brief-narrative.ts no longer defines TIER_BASE_MODELS and REGION_TO_GEO the way this test reads them"
    models = sorted(set(re.findall(r'\w+:\s*"([^"]+)"', models_block.group(1))))
    geos = sorted(set(re.findall(r'"[a-z]{2}(?:-[a-z]+)+-\d+":\s*"([a-z]+)"', geos_block.group(1))))
    assert models and geos, (models, geos)
    return models, geos


def test_the_bedrock_parser_reads_a_literal_the_way_the_dashboard_writes_it():
    sample = """
const TIER_BASE_MODELS: Record<ModelTier, string> = {
  balanced: "anthropic.claude-a-1",
  economy: "anthropic.claude-b-2:0",
};
const REGION_TO_GEO: Record<string, string> = {
  "us-east-1": "us", "us-east-2": "us",
  "eu-central-1": "eu",
  "ap-southeast-2": "au", "ap-northeast-1": "jp",
};
"""
    assert dashboard_models_and_geographies(sample) == (["anthropic.claude-a-1", "anthropic.claude-b-2:0"], ["au", "eu", "jp", "us"])


def expected_bedrock_resources() -> list:
    models, geos = dashboard_models_and_geographies(BRIEF_NARRATIVE.read_text())
    resources = [{"Fn::Sub": f"arn:aws:bedrock:*:${{AWS::AccountId}}:inference-profile/{geo}.{m}"} for geo in geos for m in models]
    return resources + [f"arn:aws:bedrock:*::foundation-model/{m}" for m in models]


def raw_statements(role: str) -> list:
    """A role's one inline policy's statements exactly as the template writes them (a conditional one still wrapped)."""
    [policy] = R[role]["Properties"]["Policies"]
    assert policy["PolicyDocument"]["Version"] == "2012-10-17"
    return policy["PolicyDocument"]["Statement"]


def canonical(items: list) -> list:
    """An order-free view: a policy's statements mean the same in any order."""
    return sorted(json.dumps(item, sort_keys=True) for item in items)


LAMBDA_TRUST = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}

DASHBOARD_STATEMENTS = [
    {"Sid": "Logs", "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
     "Resource": [{"Fn::GetAtt": "WebLogGroup.Arn"}, {"Fn::GetAtt": "JobsLogGroup.Arn"}]},
    {"Sid": "Database", "Effect": "Allow", "Action": "dsql:DbConnect", "Resource": {"Fn::GetAtt": "Database.ResourceArn"}},
    {"Sid": "ControlPlaneKey", "Effect": "Allow", "Action": ["kms:Encrypt", "kms:Decrypt", "kms:DescribeKey"],
     "Resource": {"Fn::GetAtt": "ControlPlaneKey.Arn"}},
    {"Sid": "CognitoClientSecret", "Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": {"Ref": "CognitoClientSecret"}},
    {"Sid": "ConnectedAccounts", "Effect": "Allow", "Action": "sts:AssumeRole",
     "Resource": ["arn:aws:iam::*:role/*-dashboard-reader", "arn:aws:iam::*:role/*-dashboard-manager"]},
    {"Sid": "Logins", "Effect": "Allow",
     "Action": ["cognito-idp:AdminCreateUser", "cognito-idp:AdminGetUser", "cognito-idp:AdminDeleteUser", "cognito-idp:ListUsers",
                "cognito-idp:DescribeUserPoolClient", "cognito-idp:AdminSetUserPassword", "cognito-idp:AdminUserGlobalSignOut"],
     "Resource": {"Fn::GetAtt": "UserPool.Arn"}},
    {"Sid": "RegenerateReport", "Effect": "Allow", "Action": "lambda:InvokeFunction",
     "Resource": {"Fn::Sub": "arn:aws:lambda:${AWS::Region}:${AWS::AccountId}:function:${ResourcePrefix}-dashboard-jobs"}},
    # The Updates page reads its own stack's status and first failure (check-in and updates spec 4.8): read-only, this stack only.
    {"Sid": "OwnStackStatus", "Effect": "Allow", "Action": ["cloudformation:DescribeStacks", "cloudformation:DescribeStackEvents"],
     "Resource": {"Fn::Sub": "arn:aws:cloudformation:${AWS::Region}:${AWS::AccountId}:stack/${AWS::StackName}/*"}},
    # Its Resource is built from the dashboard's own source below, so a new geography or model fails until granted.
    {"Sid": "Bedrock", "Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": None},
    {"Fn::If": ["HasReportSender",
                {"Sid": "ReportEmail", "Effect": "Allow", "Action": "ses:SendEmail",
                 "Resource": {"Fn::Sub": "arn:aws:ses:${AWS::Region}:${AWS::AccountId}:identity/*"},
                 "Condition": {"StringEquals": {"ses:FromAddress": {"Ref": "ReportSenderEmail"}}}},
                {"Ref": "AWS::NoValue"}]},
]

INSTALL_STATEMENTS = [
    {"Sid": "Logs", "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"], "Resource": {"Fn::GetAtt": "InstallLogGroup.Arn"}},
    {"Sid": "DatabaseAdmin", "Effect": "Allow", "Action": "dsql:DbConnectAdmin", "Resource": {"Fn::GetAtt": "Database.ResourceArn"}},
    {"Sid": "AdminLogin", "Effect": "Allow", "Action": ["cognito-idp:AdminCreateUser", "cognito-idp:AdminGetUser"],
     "Resource": {"Fn::GetAtt": "UserPool.Arn"}},
    {"Sid": "AssetsList", "Effect": "Allow", "Action": "s3:ListBucket", "Resource": {"Fn::GetAtt": "AssetsBucket.Arn"}},
    {"Sid": "AssetsWrite", "Effect": "Allow", "Action": ["s3:PutObject", "s3:DeleteObject"], "Resource": {"Fn::Sub": "${AssetsBucket.Arn}/*"}},
    {"Sid": "StackStatus", "Effect": "Allow", "Action": ["cloudformation:DescribeStacks", "cloudformation:DescribeStackResource"],
     "Resource": {"Fn::Sub": "arn:aws:cloudformation:${AWS::Region}:${AWS::AccountId}:stack/${AWS::StackName}/*"}},
    # The install account's connection row stores its ExternalId under this stack's own key (scan this account).
    {"Sid": "ControlPlaneKeyEncrypt", "Effect": "Allow", "Action": "kms:Encrypt", "Resource": {"Fn::GetAtt": "ControlPlaneKey.Arn"}},
]

ASSETS_READ_STATEMENTS = [
    {"Sid": "ReadServedAssets", "Effect": "Allow", "Action": "s3:GetObject",
     "Resource": [{"Fn::Sub": "${AssetsBucket.Arn}/_next/static/*"}, {"Fn::Sub": "${AssetsBucket.Arn}/brand/*"}]},
    {"Sid": "ListServedAssets", "Effect": "Allow", "Action": "s3:ListBucket", "Resource": {"Fn::GetAtt": "AssetsBucket.Arn"},
     "Condition": {"StringLike": {"s3:prefix": ["_next/static/*", "brand/*"]}}},
]


def test_the_dashboard_roles_grants_are_exactly_these():
    s = statements("DashboardRole")
    assert set(s) == {"Logs", "Database", "ControlPlaneKey", "CognitoClientSecret", "ConnectedAccounts", "Logins",
                      "RegenerateReport", "OwnStackStatus", "Bedrock", "ReportEmail"}
    assert actions(s["Database"]) == {"dsql:DbConnect"}
    assert actions(s["ControlPlaneKey"]) == {"kms:Encrypt", "kms:Decrypt", "kms:DescribeKey"}
    assert actions(s["ConnectedAccounts"]) == {"sts:AssumeRole"}
    assert s["ConnectedAccounts"]["Resource"] == ["arn:aws:iam::*:role/*-dashboard-reader", "arn:aws:iam::*:role/*-dashboard-manager"]
    # DescribeUserPoolClient is how the Agent access page reads the Ops Agent client's secret for an admin.
    # AdminSetUserPassword and AdminUserGlobalSignOut are the Team page's password reset.
    assert actions(s["Logins"]) == {"cognito-idp:AdminCreateUser", "cognito-idp:AdminGetUser", "cognito-idp:AdminDeleteUser", "cognito-idp:ListUsers",
                                    "cognito-idp:DescribeUserPoolClient", "cognito-idp:AdminSetUserPassword", "cognito-idp:AdminUserGlobalSignOut"}
    assert s["Logins"]["Resource"] == {"Fn::GetAtt": "UserPool.Arn"}
    assert s["RegenerateReport"]["Resource"] == {"Fn::Sub": "arn:aws:lambda:${AWS::Region}:${AWS::AccountId}:function:${ResourcePrefix}-dashboard-jobs"}
    assert actions(s["OwnStackStatus"]) == {"cloudformation:DescribeStacks", "cloudformation:DescribeStackEvents"}
    assert s["OwnStackStatus"]["Resource"] == {"Fn::Sub": "arn:aws:cloudformation:${AWS::Region}:${AWS::AccountId}:stack/${AWS::StackName}/*"}
    # No other CloudFormation action in the whole role, whatever its statement is called.
    assert {a for st in s.values() for a in actions(st) if a.startswith("cloudformation:")} == actions(s["OwnStackStatus"])
    assert actions(s["Bedrock"]) == {"bedrock:InvokeModel"}
    # Every geography REGION_TO_GEO can produce and every model TIER_BASE_MODELS can name, in the account's
    # own inference profiles and the foundation models behind them: no more, no fewer.
    expected = expected_bedrock_resources()
    assert sorted(map(json.dumps, s["Bedrock"]["Resource"])) == sorted(map(json.dumps, expected))
    assert s["ReportEmail"]["Condition"] == {"StringEquals": {"ses:FromAddress": {"Ref": "ReportSenderEmail"}}}
    # The whole policy, statement by statement: Effect, Action, Resource and Condition (spec 4.10, 6.2).
    pinned = copy.deepcopy(DASHBOARD_STATEMENTS)
    actual = copy.deepcopy(raw_statements("DashboardRole"))
    for stmts, resources in ((pinned, expected), (actual, None)):
        [bedrock] = [st for st in stmts if st.get("Sid") == "Bedrock"]
        # The order of a statement's resources means nothing, so both sides compare sorted.
        bedrock["Resource"] = sorted(resources if resources is not None else bedrock["Resource"], key=json.dumps)
    assert canonical(actual) == canonical(pinned)
    assert R["DashboardRole"]["Properties"]["AssumeRolePolicyDocument"] == LAMBDA_TRUST
    assert [p["PolicyName"] for p in R["DashboardRole"]["Properties"]["Policies"]] == ["dashboard"]


def test_the_bedrock_grant_follows_the_dashboards_source_not_a_list_typed_here():
    # The expected set comes from the code, so a geography or model added there is refused until the role
    # grants it. Prove that: an added geography and model each change the expectation.
    source = BRIEF_NARRATIVE.read_text()
    models, geos = dashboard_models_and_geographies(source)
    assert {"us", "eu"} <= set(geos) and len(models) >= 2  # the product's real shape, so this is not vacuous
    more_geo = source.replace('"ap-northeast-3": "jp",', '"ap-northeast-3": "jp", "me-south-1": "me",')
    assert more_geo != source and "me" in dashboard_models_and_geographies(more_geo)[1]
    more_model = source.replace('economy: "anthropic.claude-haiku-4-5-20251001-v1:0",', 'economy: "anthropic.claude-haiku-4-5-20251001-v1:0", premium: "anthropic.claude-next-1",')
    assert more_model != source and "anthropic.claude-next-1" in dashboard_models_and_geographies(more_model)[0]


def test_the_install_roles_grants_are_exactly_these():
    s = statements("InstallRole")
    assert set(s) == {"Logs", "DatabaseAdmin", "AdminLogin", "AssetsList", "AssetsWrite", "StackStatus", "ControlPlaneKeyEncrypt"}
    assert actions(s["DatabaseAdmin"]) == {"dsql:DbConnectAdmin"}
    assert actions(s["AdminLogin"]) == {"cognito-idp:AdminCreateUser", "cognito-idp:AdminGetUser"}
    assert actions(s["AssetsList"]) == {"s3:ListBucket"} and actions(s["AssetsWrite"]) == {"s3:PutObject", "s3:DeleteObject"}
    # DescribeStackResource is how Prepare finds its own stack's AgentsStack, which it cannot reference.
    assert actions(s["StackStatus"]) == {"cloudformation:DescribeStacks", "cloudformation:DescribeStackResource"}
    assert s["StackStatus"]["Resource"] == {"Fn::Sub": "arn:aws:cloudformation:${AWS::Region}:${AWS::AccountId}:stack/${AWS::StackName}/*"}
    assert actions(s["ControlPlaneKeyEncrypt"]) == {"kms:Encrypt"}
    assert s["ControlPlaneKeyEncrypt"]["Resource"] == {"Fn::GetAtt": "ControlPlaneKey.Arn"}
    assert canonical(raw_statements("InstallRole")) == canonical(INSTALL_STATEMENTS)
    assert R["InstallRole"]["Properties"]["AssumeRolePolicyDocument"] == LAMBDA_TRUST
    assert [p["PolicyName"] for p in R["InstallRole"]["Properties"]["Policies"]] == ["install"]


def test_the_assets_role_reads_only_the_two_served_prefixes():
    s = statements("AssetsReadRole")
    assert set(s) == {"ReadServedAssets", "ListServedAssets"}
    assert s["ReadServedAssets"]["Resource"] == [{"Fn::Sub": "${AssetsBucket.Arn}/_next/static/*"}, {"Fn::Sub": "${AssetsBucket.Arn}/brand/*"}]
    assert s["ListServedAssets"]["Condition"] == {"StringLike": {"s3:prefix": ["_next/static/*", "brand/*"]}}
    assert canonical(raw_statements("AssetsReadRole")) == canonical(ASSETS_READ_STATEMENTS)
    assert R["AssetsReadRole"]["Properties"]["AssumeRolePolicyDocument"] == {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    assert [p["PolicyName"] for p in R["AssetsReadRole"]["Properties"]["Policies"]] == ["read-assets"]


def test_no_role_grants_a_wildcard_resource():
    # Every statement of all three roles names its resources; a "*" alone, or among a list, is refused.
    for role in ("DashboardRole", "InstallRole", "AssetsReadRole"):
        for stmt in statements(role).values():
            resource = stmt["Resource"]
            assert "*" not in (resource if isinstance(resource, list) else [resource]), (role, stmt["Sid"])


def test_the_assets_bucket_is_private_and_refuses_plain_http():
    p = R["AssetsBucket"]["Properties"]
    assert p["PublicAccessBlockConfiguration"] == {k: True for k in ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets")}
    assert p["OwnershipControls"] == {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}
    assert "VersioningConfiguration" not in p and "BucketName" not in p
    [deny] = R["AssetsBucketPolicy"]["Properties"]["PolicyDocument"]["Statement"]
    assert deny["Effect"] == "Deny" and deny["Condition"] == {"Bool": {"aws:SecureTransport": "false"}}


# ---- alarms, outputs, wording -------------------------------------------------------------------


def test_the_alarms_exist_only_with_an_alarm_email():
    alarms = of_type("AWS::CloudWatch::Alarm")
    assert set(alarms) == {"JobsErrorsAlarm", "JobsHeartbeatAlarm", "WebErrorsAlarm", "WafBlockedAlarm"}
    for name, a in alarms.items():
        assert a["Condition"] == ("WafAlarm" if name == "WafBlockedAlarm" else "HasAlarmEmail"), name
        assert a["Properties"]["AlarmActions"] == [{"Ref": "AlarmTopic"}], name
        # FILL turns the windows before the function existed into zeros, so the jobs-not-running alarm
        # fires in a new install's first half hour: it alone sends the all-clear. The others treat
        # missing data as not breaching, and an all-clear mail for an alarm that never fired is noise.
        expected_ok = [{"Ref": "AlarmTopic"}] if name == "JobsHeartbeatAlarm" else None
        assert a["Properties"].get("OKActions") == expected_ok, name
        # The description is the only part of the email this template writes: it has to say what to do.
        text = a["Properties"]["AlarmDescription"]
        text = text["Fn::Sub"] if isinstance(text, dict) else text
        assert "log group" in text or "Lambda function" in text or "nothing to do" in text, name
        assert len(text) < 1024 and "\u2014" not in text and "\u2013" not in text, name
    for topic in (R["AlarmTopic"], ONBOARDING["Resources"]["FindingsKeyAlertTopic"]):
        assert topic["Properties"]["DisplayName"] == "OpsyBots alerts"
    dims = {d["Name"] for d in alarms["WafBlockedAlarm"]["Properties"]["Dimensions"]}
    assert dims == {"WebACL", "Rule", "Region"}


def test_the_alarm_email_also_hears_this_accounts_findings_key_deletion():
    # The agents template emails a scheduled deletion of its findings key through its own topic
    # (FindingsKeyAlertTopicArn), and has no address of its own: a new parameter there would break
    # every older agents stack's update command. So the dashboard's alarm address subscribes to its
    # own account's topic, and only when this account is scanned, as the adoption rule requires.
    sub = R["FindingsKeyAlertEmail"]
    assert sub["Type"] == "AWS::SNS::Subscription" and sub["Condition"] == "AlertsThisAccount"
    assert T["Conditions"]["AlertsThisAccount"] == {
        "Fn::And": [{"Fn::Condition": "ScansThisAccount"}, {"Fn::Condition": "HasAlarmEmail"}]
    }
    assert sub["Properties"] == {
        "TopicArn": {"Fn::GetAtt": "AgentsStack.Outputs.FindingsKeyAlertTopicArn"},
        "Protocol": "email",
        "Endpoint": {"Ref": "AlarmEmail"},
    }
    assert ONBOARDING["Outputs"]["FindingsKeyAlertTopicArn"]["Value"] == {"Ref": "FindingsKeyAlertTopic"}
    assert "findings key for deletion" in " ".join(T["Parameters"]["AlarmEmail"]["Description"].split())


def test_the_outputs_name_what_the_guide_and_the_wizard_need():
    assert set(T["Outputs"]) == {"DashboardUrl", "DashboardRoleArn", "ExecuteApiUrl", "DomainTarget", "Version"}
    assert T["Outputs"]["DashboardRoleArn"]["Value"] == {"Fn::GetAtt": "DashboardRole.Arn"}
    assert T["Outputs"]["Version"]["Value"] == VERSION_IN_MAP


def test_the_parameter_descriptions_tell_a_customer_what_they_will_meet():
    def words(name: str) -> str:
        return " ".join(T["Parameters"][name]["Description"].split())

    # A domain with neither a certificate nor a zone has the stack wait on the customer's own DNS.
    cert = words("CertificateArn")
    assert "With Route 53 hosted zone ID empty too" in cert and "possibly for hours" in cert
    assert "DNS validation record" in cert and "stack's events" in cert
    # CloudFormation names the assets bucket and the Cognito client secret, so the prefix does not name every resource.
    prefix = words("ResourcePrefix")
    assert "every resource" not in prefix
    assert "functions, roles and other named resources <prefix>-dashboard-*" in prefix
    assert "cannot change afterwards" in prefix
    assert "Empty sends reports to Slack only" in words("ReportSenderEmail")
    # Who can connect an agent, what it can read and where that goes, before anyone says yes.
    assert words("EnableAgentAccess") == (
        "yes lets people who can sign in to this dashboard connect their own AI agents to read its findings, "
        "limited to the accounts they can see. It adds a Cognito sign-in page. What an agent reads goes to the "
        "company that runs that agent."
    )
    # What the one request to us is, what it carries and what "no" does, where it is turned off.
    assert words("CheckForUpdates") == (
        "yes downloads the public list of OpsyBots releases once a day, or an hour after a failed try, so the "
        "dashboard can say when there is an update. The request carries nothing about you or this install. no never downloads it. Nothing is installed "
        "by itself either way."
    )
    # The gateway holds the agents' address, and only a new deployment changes it there.
    assert words("DisableExecuteApiEndpoint").endswith("Changing this changes the address AI agents use, so each one must be connected again.")
    # Beside the parameter the reader is about to change, not beside the one that makes it matter.
    assert words("DomainName").endswith(
        "If Turn off the default address is yes, set it to no in the update that changes this, and back to yes in the next one."
    )
    # What yes runs, and where to stop one agent, now that the form has no switch per agent.
    scan = words("ScanThisAccount")
    assert "every OpsyBots agent" in scan and "pause any of them from the dashboard" in scan


def test_no_dash_no_evaluation_wording_and_no_literal_signer_prefix_outside_the_mapping():
    assert "\u2014" not in TEXT and "\u2013" not in TEXT
    assert not re.search(r"(?i)\b(evaluation|trial)\b", TEXT)
    mapping_lines = [l for l in TEXT.splitlines() if "ProfileVersionArn: arn:aws:signer:" in l]
    assert TEXT.count("arn:aws:signer:") == len(mapping_lines) == 6


PQ_POLICY = "SecurityPolicy_TLS13_1_2_PQ_2025_09"


def test_every_rest_api_and_domain_offers_post_quantum_tls():
    """A regional REST API with no policy defaults to TLS_1_0, and a default install serves the
    dashboard on its execute-api address too (DisableExecuteApiEndpoint defaults to no). AWS
    documents hybrid ML-KEM only on the _PQ_ policies, and an enhanced policy requires an endpoint
    access mode; BASIC is AWS's migration step before STRICT."""
    kinds = {"AWS::ApiGateway::RestApi", "AWS::ApiGateway::DomainName"}
    found = {name: r for name, r in R.items() if r["Type"] in kinds}
    assert set(found) == {"Api", "ApiDomain", "RedirectApi"}
    for name, r in found.items():
        assert r["Properties"]["SecurityPolicy"] == PQ_POLICY, name
        assert r["Properties"]["EndpointAccessMode"] == "BASIC", name
