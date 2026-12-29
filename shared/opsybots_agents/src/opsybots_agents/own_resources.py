# SPDX-License-Identifier: Apache-2.0
"""Which AWS resources in the scanned account this OpsyBots install created.

One rule for every agent: a gap on a resource OpsyBots created is reported apart from the
customer's own, as information, with the reason. It is never hidden, and never counted among
theirs, because the customer cannot change it: the next stack update would put it back.

The names come from the two CloudFormation templates and are matched whole. A prefix match would be
wrong: an install can use a short prefix such as `hub`, and a customer's `hub-orders` is theirs.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass

# What follows `<ResourcePrefix>-` in a function or role name, in opsybots-onboarding.yaml.
AGENTS_STACK_NAMES = (
    "commitment-scanner",
    "cost-watchdog",
    "dashboard-manager",
    "dashboard-reader",
    "drift-watcher",
    "empty-findings-bucket",
    "first-run-kickoff",
    "iam-auditor",
    "performance-scanner",
    "quantum-scanner",
    "reliability-scanner",
    "security-scanner",
    "sunset-scanner",
    "threat-scanner",
)

# The same, in opsybots-dashboard.yaml. Its prefix need not be the agents', so the dashboard role's
# own name, `<prefix>-dashboard`, is where the prefix is read from.
DASHBOARD_STACK_NAMES = (
    "dashboard",
    "dashboard-assets-read",
    "dashboard-install",
    "dashboard-jobs",
    "dashboard-web",
)

# Lambda made a log group, with no retention, for each of these two functions before the template
# gave them one of their own. An update leaves the old one there, with nothing writing to it.
_UNUSED_LOG_GROUPS = ("empty-findings-bucket", "first-run-kickoff")
_LAMBDA_LOGS = "/aws/lambda/"

# CloudFormation names the dashboard's assets bucket `<stack>-assetsbucket-<random>`, and the stack's
# name is the customer's choice, so the template tags the bucket too.
ASSETS_BUCKET_TAG = ("opsybots:resource", "dashboard-assets")


def _role_name(arn: str) -> str | None:
    """The role's name, path excluded, or None when the ARN is not a role's."""
    if ":role/" not in arn:
        return None
    return arn.split(":role/", 1)[1].rsplit("/", 1)[-1]


def _account(arn: str) -> str | None:
    parts = arn.split(":")
    return parts[4] if len(parts) > 5 else None


@dataclass(frozen=True)
class OwnResources:
    """With neither the prefix nor the dashboard principal set, nothing is OpsyBots' own."""

    account_id: str | None = None
    resource_prefix: str | None = None
    dashboard_principal_arn: str | None = None

    @classmethod
    def from_env(cls, account_id: str | None = None) -> OwnResources:
        """From what the agents template sets on a function; empty means unset."""
        return cls(
            account_id,
            os.environ.get("RESOURCE_PREFIX") or None,
            os.environ.get("DASHBOARD_PRINCIPAL_ARN") or None,
        )

    def agents_name(self, name: str) -> bool:
        """A name the agents' stack gives, as against the dashboard's."""
        return bool(self.resource_prefix) and name in {
            f"{self.resource_prefix}-{n}" for n in AGENTS_STACK_NAMES
        }

    def _dashboard_name(self, name: str, account_id: str | None) -> bool:
        arn = self.dashboard_principal_arn
        role = _role_name(arn) if arn else None
        if not role or not role.endswith("-dashboard") or account_id != _account(arn):
            return False
        prefix = role.removesuffix("dashboard")
        return name in {f"{prefix}{n}" for n in DASHBOARD_STACK_NAMES}

    def named(self, name: str | None) -> bool:
        """A function or role in the scanned account."""
        if not name:
            return False
        return self.agents_name(name) or self._dashboard_name(name, self.account_id)

    def principal(self, arn: str | None) -> bool:
        """An IAM principal's ARN: one of our roles, or the exact principal the agents' stack was
        told is its dashboard. The agents' roles are in the account they scan, so the same name in
        another account is somebody else's."""
        if not arn:
            return False
        if arn == self.dashboard_principal_arn:
            return True
        name, account = _role_name(arn), _account(arn)
        if name is None:
            return False
        scanned = self.account_id is None or account == self.account_id
        return (scanned and self.agents_name(name)) or self._dashboard_name(name, account)

    def stack(self, stack: dict) -> bool:
        """A stack from describe_stacks, made from either template: each puts the ARN of a role it
        made in its outputs."""
        return str(stack.get("Description") or "").startswith("OpsyBots ") and any(
            self.principal(o.get("OutputValue")) for o in stack.get("Outputs") or []
        )

    def log_group(self, name: str) -> bool:
        """The log group of one of our functions, two of which are named `<function>/stack`."""
        return name.startswith(_LAMBDA_LOGS) and self.named(
            name.removeprefix(_LAMBDA_LOGS).removesuffix("/stack")
        )

    def unused_log_group(self, name: str) -> bool:
        """A log group an earlier version left behind."""
        return bool(self.resource_prefix) and name in {
            f"{_LAMBDA_LOGS}{self.resource_prefix}-{n}" for n in _UNUSED_LOG_GROUPS
        }

    def resource(self, arn: str, read_tags: Callable[[], list[dict]] = list) -> bool:
        """The ARN of a function, its log group, a role or one of the two buckets. Nothing else we
        create has a name that says so. `read_tags` is as in `assets_bucket`."""
        parts = arn.split(":", 5)
        if len(parts) < 6:
            return False
        service, account, rest = parts[2], parts[4], parts[5]
        if service == "s3":
            return self.findings_bucket(rest) or self.assets_bucket(rest, read_tags)
        if service == "iam":
            return self.principal(arn)
        if self.account_id not in (None, account):
            return False
        kind, _, name = rest.partition(":")
        name = name.split(":", 1)[0]
        return (service == "lambda" and kind == "function" and self.named(name)) or (
            service == "logs" and kind == "log-group" and self.log_group(name)
        )

    def findings_bucket(self, name: str) -> bool:
        return bool(self.resource_prefix) and name == f"{self.resource_prefix}-agent-findings"

    def assets_bucket(self, name: str, read_tags: Callable[[], list[dict]]) -> bool:
        """`read_tags` is called only for a name CloudFormation could have given this bucket."""
        if not self.dashboard_principal_arn or "-assetsbucket-" not in name:
            return False
        key, value = ASSETS_BUCKET_TAG
        return any(t.get("Key") == key and t.get("Value") == value for t in read_tags())
