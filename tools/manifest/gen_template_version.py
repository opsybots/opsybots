# SPDX-License-Identifier: Apache-2.0
"""Write the dashboard template's per-release lines from agents.manifest.json (customer-edition install
package spec 4.4).

The template has no version parameter: a console update pre-fills every parameter's previous value,
so one would quietly pair a new template with old code. The version is a constant in four lines
instead, and only these four change from one release to the next:

    Mappings.Release.Opsybots.Version          the version itself
    ApiDeploymentV<X>x<Y>x<Z>:                 the deployment the stage serves with the execute-api
    ApiDeploymentV<X>x<Y>x<Z>Closed:           address on, and the one with it off (API Gateway applies
                                               that setting only through a new deployment)
    ApiStage's DeploymentId line               picks one of the two

A new logical id every release is what makes every release redeploy the API. check_agents.py's Check 4
fails when these lines are not the manifest's version. Preflight's R6a admits a changed template
line in a release commit when it has one of four shapes (a `Default: vX.Y.Z` line, a `Version: vX.Y.Z`
line, an ApiDeployment logical id, or the stage's DeploymentId line), so it admits any line of those
shapes, not only these four. When the template is absent this generator returns without writing or
printing anything, where the three other generators print a `skip:` line saying why.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TEMPLATE = REPO / "cloudformation" / "opsybots-dashboard.yaml"
MANIFEST = REPO / "agents.manifest.json"

VERSION_LINE = re.compile(r"(?m)^(      Version: )v\d+\.\d+\.\d+$")
DEPLOYMENT_ID = re.compile(r"(?m)^  ApiDeploymentV\d+x\d+x\d+(Closed)?:$")
#: Any mention of a deployment id, wherever it sits (a DependsOn, an Fn::GetAtt, an Output). The two
#: ids and the stage line's two references are the only ones the generator rewrites, so a fifth would
#: be left naming last release's deployment.
DEPLOYMENT_REF = re.compile(r"ApiDeploymentV\d+x\d+x\d+")
STAGE_LINE = re.compile(
    r"(?m)^      DeploymentId: !If \[DisableEndpoint, !Ref ApiDeploymentV\d+x\d+x\d+Closed, !Ref ApiDeploymentV\d+x\d+x\d+\]$"
)


def deployment_id(version: str) -> str:
    m = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", version)
    if not m:
        raise ValueError(f"{version!r} is not a release version vX.Y.Z")
    return "ApiDeploymentV" + "x".join(m.groups())


def render_template_version(text: str, version: str) -> str:
    dep = deployment_id(version)
    for pattern, what, want in (
        (VERSION_LINE, "Mappings.Release.Opsybots.Version line", 1),
        (DEPLOYMENT_ID, "ApiDeployment logical id", 2),
        (STAGE_LINE, "ApiStage DeploymentId line", 1),
    ):
        found = len(pattern.findall(text))
        if found != want:
            raise ValueError(f"expected {want} {what}, found {found}")
    if sorted(m.group(1) or "" for m in DEPLOYMENT_ID.finditer(text)) != ["", "Closed"]:
        raise ValueError("expected one ApiDeployment id with the Closed suffix and one without")
    refs = len(DEPLOYMENT_REF.findall(text))
    if refs != 4:
        raise ValueError(
            f"expected 4 ApiDeployment references (the two ids and the stage line's two), found {refs}: "
            "another line names a deployment id and would be left at the old version"
        )
    text = VERSION_LINE.sub(lambda m: m.group(1) + version, text)
    text = DEPLOYMENT_ID.sub(lambda m: f"  {dep}{m.group(1) or ''}:", text)
    return STAGE_LINE.sub(f"      DeploymentId: !If [DisableEndpoint, !Ref {dep}Closed, !Ref {dep}]", text)


def main() -> int:
    if not TEMPLATE.exists():
        return 0
    version = json.loads(MANIFEST.read_text())["artifactVersion"]
    text = TEMPLATE.read_text()
    new = render_template_version(text, version)
    if new != text:
        TEMPLATE.write_text(new)
        print(f"wrote {TEMPLATE.relative_to(REPO)} at {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
