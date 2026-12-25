# SPDX-License-Identifier: Apache-2.0
"""Render a published template's signing-profile mapping (customer-edition release engineering spec 4.5).

Every template listed in agents.manifest.json `signedTemplates` carries exactly this placeholder,
one entry per home region, which cfn-lint and the leak scan both accept:

    Mappings:
      RegionToSigningProfile:
        us-east-1:
          ProfileVersionArn: arn:aws:signer:us-east-1:000000000000:/signing-profiles/placeholder/placeholder

`render` replaces each entry with the pinned release profile version ARN of
.github/release/signing-profiles.json, and refuses:

- a listed template with no RegionToSigningProfile mapping, or whose mapping regions differ from homeRegions;
- a mapping that appears more than once in the template;
- a home region with no pinned version, or a pinned value that is not a Signer ARN in that region;
- an entry that is not the placeholder, and a template that carries the mapping but is not listed;
- a rendered mapping that does not name exactly the pinned versions. This postcondition catches a
  duplicated region key whose first entry is hand-written, and an extra entry the ENTRY pattern cannot
  read (a flow-style or quoted key), because the mapping block must hold one ProfileVersionArn line
  per home region and read back as the pinned versions;
- any Signer ARN in the rendered output that is not one of the pinned versions (an unlisted template may name none at all), which is checked on the whole output so that an entry the mapping reader cannot see, after a comment line, under a quoted key, or in a second header with a trailing comment, cannot survive;
- any output still containing 000000000000. This check is fail-closed: a placeholder ARN quoted in a
  comment or a Description also refuses the template.

Templates are read from git at the release commit (`git show <commit>:<path>`), never from a build
artifact (spec 4.4).
"""

from __future__ import annotations

import re

MAPPING = "RegionToSigningProfile"
PLACEHOLDER_ACCOUNT = "000000000000"
ENTRY = re.compile(r"^    ([a-z]{2}-[a-z]+-\d):\n      ProfileVersionArn: (\S+)\n", re.M)


def placeholder_arn(region: str) -> str:
    return f"arn:aws:signer:{region}:{PLACEHOLDER_ACCOUNT}:/signing-profiles/placeholder/placeholder"


class RenderError(Exception):
    pass


def _block(text: str) -> tuple[int, int] | None:
    start = text.find(f"\n  {MAPPING}:\n")
    if start < 0:
        return None
    start += len(f"\n  {MAPPING}:\n")
    end = start
    for m in re.finditer(r"^.*\n", text[start:], re.M):
        line = m.group(0)
        if line.startswith("    ") or not line.strip():
            end = start + m.end()
            continue
        break
    return start, end


def _block_text(text: str) -> str:
    span = _block(text)
    return "" if span is None else text[span[0] : span[1]]


def mapping_regions(text: str) -> dict[str, str] | None:
    """{region: ARN} of the mapping, or None when the template has none."""
    span = _block(text)
    if span is None:
        return None
    return dict(ENTRY.findall(text[span[0] : span[1]]))


def render(path: str, text: str, listed: bool, home_regions: list[str], versions: dict[str, str]) -> str:
    headers = len(re.findall(rf"^  {MAPPING}:[ \t]*(#.*)?$", text, re.M))
    if headers > 1:
        raise RenderError(f"{path}: {MAPPING} appears more than once")
    entries = mapping_regions(text)
    if not listed:
        if entries is not None:
            raise RenderError(f"{path} carries {MAPPING} but is not in agents.manifest.json signedTemplates")
        out = text
    else:
        if entries is None:
            raise RenderError(f"{path} is in signedTemplates but has no {MAPPING} mapping")
        if set(entries) != set(home_regions):
            missing, extra = sorted(set(home_regions) - set(entries)), sorted(set(entries) - set(home_regions))
            raise RenderError(f"{path}: {MAPPING} regions differ from homeRegions (missing {missing}, extra {extra})")
        for region in home_regions:
            if region not in versions:
                raise RenderError(f"no pinned release profile version for {region}")
            if not versions[region].startswith(f"arn:aws:signer:{region}:"):
                raise RenderError(
                    f"{path}: the pinned release profile version for {region} is {versions[region]!r}, "
                    f"not a Signer ARN in {region}"
                )
        out = text
        for region, arn in entries.items():
            if arn != placeholder_arn(region):
                raise RenderError(f"{path}: {MAPPING}.{region} is {arn}, not the placeholder")
            out = out.replace(f"ProfileVersionArn: {arn}\n", f"ProfileVersionArn: {versions[region]}\n", 1)
    if PLACEHOLDER_ACCOUNT in out:
        raise RenderError(f"{path}: the rendered template still contains {PLACEHOLDER_ACCOUNT}")
    if listed and (
        _block_text(out).count("ProfileVersionArn:") != len(home_regions)
        or mapping_regions(out) != {region: versions[region] for region in home_regions}
    ):
        raise RenderError(f"{path}: the rendered {MAPPING} does not name exactly the pinned versions")
    names = set(re.findall(r"arn:aws:signer:[^\s\"',\]\}]+", out))
    if listed:
        extra = names - {versions[region] for region in home_regions}
    elif "arn:aws:signer:" in out:
        extra = names or {"arn:aws:signer:"}
    else:
        extra = set()
    if extra:
        raise RenderError(
            f"{path}: the rendered template names a Signer ARN that is not a pinned release profile "
            f"version: {sorted(extra)}"
        )
    return out
