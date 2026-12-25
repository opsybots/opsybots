// SPDX-License-Identifier: Apache-2.0
// Dashboard-side "About" copy for each agent. Presentation only - the dashboard
// is the sole consumer, so this stays out of agents.manifest.json / codegen.
// House copy rule: no em dashes.

export interface AgentProfile {
  whatItDoes: string;
  whatItSolves: string;
  howItWorks: string;
  boundaries: string;
}

const PROFILES: Record<string, AgentProfile> = {
  "cost-watchdog": {
    whatItDoes:
      "Scans your account each week for over-provisioned and idle resources: oversized EC2 and RDS instances, unattached EBS volumes, idle load balancers, and orphaned snapshots and IPs.",
    whatItSolves:
      "Cloud waste accrues quietly and never trips an alarm. Cost Watchdog turns it into a prioritized, dollar-tagged worklist you can act on before it lands on the bill.",
    howItWorks:
      "Deterministic AWS reads propose candidates, then an LLM review sets the final severity and a plain-English recommendation. Severity is banded by monthly dollar waste, and the agent never changes a resource it scans.",
    boundaries:
      "It owns the over-provisioned and idle lens. Under-provisioning is Performance Scanner's job, and Savings Plan or Reserved Instance purchasing is Commitment Scanner's.",
  },
  "iam-auditor": {
    whatItDoes:
      "Audits identity risk across your account: over-privileged roles and users, stale credentials, missing MFA, risky trust policies, and identity-related Access Analyzer findings.",
    whatItSolves:
      "Identity is the most common breach path, and permission sprawl is hard to see by hand. IAM Auditor surfaces the risky principals so you can tighten access.",
    howItWorks:
      "Deterministic IAM and Access Analyzer reads propose candidates, then an LLM review sets a risk-based severity and recommendation. It runs account-global and never changes a resource it scans.",
    boundaries:
      "It owns identity risk. Service enablement and config posture belong to Guardrail Auditor, and reading the managed detectors' findings belongs to Threat Digest.",
  },
  "security-scanner": {
    whatItDoes:
      "Checks security posture and configuration across detection, network, encryption, data exposure, and coverage: is logging and GuardDuty on, are resources encrypted, are snapshots or policies publicly exposed.",
    whatItSolves:
      "Misconfiguration is the quiet default. Guardrail Auditor catches the open doors and missing guardrails before they become incidents.",
    howItWorks:
      "Domain-tagged deterministic scanners run daily across every check, then an LLM review sets severity with a compliance bump where the org context calls for it. It never changes a resource it scans.",
    boundaries:
      "It owns enablement and config posture. Identity risk is IAM Auditor, and reading the managed detectors' findings is Threat Digest.",
  },
  "drift-watcher": {
    whatItDoes:
      "Tracks which resources appear and disappear in your account by diffing a rolling inventory snapshot each run, per region.",
    whatItSolves:
      "Unexpected infrastructure changes are easy to miss. Drift Watcher flags what showed up or vanished so nothing changes unnoticed.",
    howItWorks:
      "It enumerates taggable resources, snapshots the ARN set, and diffs against the prior snapshot. This is a pure existence diff, so it uses no LLM and changes nothing it scans; the snapshot it keeps is written to its own prefix in your findings bucket.",
    boundaries:
      "It reports existence changes only, not configuration drift or who made the change. Resilience config is Reliability Scanner, and version currency is Sunset Scanner.",
  },
  "reliability-scanner": {
    whatItDoes:
      "Reviews resilience posture: backups, multi-AZ and failover, retention, and single points of failure across your account, per region.",
    whatItSolves:
      "Gaps in backup and redundancy stay invisible until an outage. Reliability Scanner finds them while it is still cheap to fix.",
    howItWorks:
      "Deterministic reads propose candidates, then an LLM review sets severity with production and compliance bumps that can stack. It never changes a resource it scans.",
    boundaries:
      "It owns resilience config. Existence drift is Drift Watcher, performance headroom is Performance Scanner, and end-of-support currency is Sunset Scanner.",
  },
  "performance-scanner": {
    whatItDoes:
      "Looks for under-provisioned and saturated resources: throttling, high saturation, missing autoscaling, and caching gaps across your account, per region.",
    whatItSolves:
      "Under-provisioning shows up as slow, flaky user experience rather than a line on the bill. Performance Scanner points to where more headroom or scaling is needed.",
    howItWorks:
      "Deterministic reads propose candidates, then an LLM review sets a saturation and scaling severity with a production bump. There is no dollar figure here by design, and it never changes a resource it scans.",
    boundaries:
      "It owns the under-provisioned lens. The over-provisioned and idle lens is Cost Watchdog's.",
  },
  "commitment-scanner": {
    whatItDoes:
      "Reviews purchasing posture from Cost Explorer: Savings Plans and RDS Reserved Instance coverage, utilization, and upcoming expiry.",
    whatItSolves:
      "Committed-use discounts are money left on the table when coverage is low or a commitment is about to lapse. Commitment Scanner keeps that posture visible.",
    howItWorks:
      "It reads Cost Explorer aggregates, then an LLM review sets an opportunity and waste severity banded by monthly dollars. It never names an individual instance, and it changes nothing it scans.",
    boundaries:
      "It reasons about purchasing aggregates. Resource-level waste is Cost Watchdog's job.",
  },
  "sunset-scanner": {
    whatItDoes:
      "Flags end-of-support and currency risk: deprecated Lambda runtimes, end-of-life engine versions, previous-generation hardware, expiring certificates, and pending forced maintenance.",
    whatItSolves:
      "Forced upgrades and expiring certs become emergencies when they surprise you. Sunset Scanner gives you runway to plan the work.",
    howItWorks:
      "It combines live status APIs with curated end-of-life tables, then an LLM review sets an urgency-banded severity with production and regulated bumps. It never changes a resource it scans.",
    boundaries:
      "It measures versions, runtimes, hardware generation, and certificates. Existence drift is Drift Watcher, and resilience config is Reliability Scanner.",
  },
  "threat-scanner": {
    whatItDoes:
      "Reads what your managed AWS detectors already found and narrates a per-region digest across three lenses: GuardDuty threats, Amazon Inspector vulnerabilities, and Security Hub failing controls.",
    whatItSolves:
      "Detector findings pile up across three consoles and lose context. Threat Digest rolls them into one triaged digest so the signal is not lost in the noise.",
    howItWorks:
      "It reads each detector sorted by severity, then an LLM review triages the top findings for production, internet-facing, and regulated-data context. It stays silent when GuardDuty is off and never changes a resource it scans.",
    boundaries:
      "It reads the managed detectors' findings. Whether those services are enabled is Guardrail Auditor, and identity risk is IAM Auditor.",
  },
  "quantum-scanner": {
    whatItDoes:
      "Checks post-quantum readiness, per region: the TLS security policies on load balancers, API Gateway, Transfer Family, OpenSearch, and Cognito domains, VPN and PostgreSQL key exchange, KMS key specs, Private CA and ACM certificates, and a CloudTrail sample of how your workloads connect to AWS APIs. CloudFront, AWS IoT domains and AWS Signer profiles are tracked in its inventory.",
    whatItSolves:
      "Traffic recorded today could be decrypted once a capable quantum computer exists, and the fix is often a setting AWS already offers. Quantum Readiness reports, for each surface, what post-quantum option AWS offers and whether you use it, so the migration has a worklist.",
    howItWorks:
      "Read-only AWS reads propose candidates and keep a per-region cryptography inventory in its own prefix of your findings bucket, then an LLM review may move each draft severity by one level for context. It never changes a resource it scans.",
    boundaries:
      "It reports what AWS offers and whether it is in use, and it never claims the account is quantum-safe. Cryptography inside your own application code is out of scope, and whether encryption is enabled at all is Guardrail Auditor's.",
  },
};

export const AGENT_PROFILE_IDS: readonly string[] = Object.keys(PROFILES);

/** Rich About copy for an agent, or null when no profile is authored (About button hides). */
export function agentProfile(agentId: string): AgentProfile | null {
  return PROFILES[agentId] ?? null;
}
