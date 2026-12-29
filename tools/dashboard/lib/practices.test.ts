// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  rollupPractices,
  summarizePractices,
  groupPracticesByPillar,
  checkNameOf,
  findingsForPractice,
  practiceForCheck,
  gapEvidence,
  splitGroupRows,
  refusedActions,
  type PracticeCheckState,
  type PracticeRow,
  type PracticeSource,
  type PracticeStatus,
} from "./practices";
import type { GeneratedPractice } from "./practices.generated";
import type { CheckResult } from "./schema/findings";

const CATALOG: GeneratedPractice[] = [
  {
    id: "cloudtrail-all-regions",
    label: "CloudTrail is recording in every region",
    why: "No record of who changed what.",
    pillarId: "security",
    checks: [{ agent: "security-scanner", check: "cloudtrail_posture" }],
    references: [{ framework: "cis-aws-3.0", id: "3.1" }],
  },
  {
    id: "threat-detection-on",
    label: "Threat detection is enabled",
    why: "Nothing watches for compromise.",
    pillarId: "security",
    checks: [
      { agent: "security-scanner", check: "guardduty_enabled" },
      { agent: "security-scanner", check: "guardduty_feature_coverage" },
    ],
    references: [],
  },
];

function source(regions: Record<string, CheckResult[] | null>): PracticeSource[] {
  return [
    {
      agentId: "security-scanner",
      displayName: "Guardrail Auditor",
      regionRuns: Object.entries(regions).map(([aws_region, checks]) => ({
        scope: { aws_region },
        checks,
      })),
    },
  ];
}

const pass = (name: string): CheckResult => ({ name, status: "pass", findings_count: 0 });
const fail = (name: string): CheckResult => ({
  name,
  status: "fail",
  findings_count: 2,
  worst_severity: "high",
});
const accepted = (name: string): CheckResult => ({
  name,
  status: "accepted",
  findings_count: 1,
  worst_severity: "medium",
});
const errored = (name: string): CheckResult => ({
  name,
  status: "error",
  findings_count: 0,
  error_kind: "AccessDeniedException",
});

function statusOf(rows: ReturnType<typeof rollupPractices>, id: string) {
  return rows.find((r) => r.id === id)?.status;
}

describe("rollupPractices", () => {
  it("reports in_place when every backing check passed", () => {
    const rows = rollupPractices(source({ "us-east-1": [pass("cloudtrail_posture")] }), CATALOG);
    expect(statusOf(rows, "cloudtrail-all-regions")).toBe("in_place");
  });

  it("reports a gap when a backing check failed", () => {
    const rows = rollupPractices(source({ "us-east-1": [fail("cloudtrail_posture")] }), CATALOG);
    expect(statusOf(rows, "cloudtrail-all-regions")).toBe("gap");
  });

  it("reports accepted when the only finding is suppressed", () => {
    const rows = rollupPractices(source({ "us-east-1": [accepted("cloudtrail_posture")] }), CATALOG);
    expect(statusOf(rows, "cloudtrail-all-regions")).toBe("accepted");
  });

  it("reports not_verified when a backing check errored", () => {
    const rows = rollupPractices(source({ "us-east-1": [errored("cloudtrail_posture")] }), CATALOG);
    expect(statusOf(rows, "cloudtrail-all-regions")).toBe("not_verified");
  });

  it("ranks a gap above an error and an error above accepted", () => {
    const rows = rollupPractices(
      source({ "us-east-1": [fail("guardduty_enabled"), errored("guardduty_feature_coverage")] }),
      CATALOG,
    );
    expect(statusOf(rows, "threat-detection-on")).toBe("gap");

    const rows2 = rollupPractices(
      source({
        "us-east-1": [accepted("guardduty_enabled"), errored("guardduty_feature_coverage")],
      }),
      CATALOG,
    );
    expect(statusOf(rows2, "threat-detection-on")).toBe("not_verified");
  });

  // THE REGRESSION TEST. A DR region masking the primary is the recurring bug in this codebase.
  it("takes the worst region, so a passing region cannot mask a failing one", () => {
    const rows = rollupPractices(
      source({
        "us-east-1": [pass("cloudtrail_posture")],
        "eu-west-1": [fail("cloudtrail_posture")],
      }),
      CATALOG,
    );
    expect(statusOf(rows, "cloudtrail-all-regions")).toBe("gap");
    expect(rows.find((r) => r.id === "cloudtrail-all-regions")?.states).toHaveLength(2);
  });

  it("reports not_checked when checks is null, never in_place", () => {
    const rows = rollupPractices(source({ "us-east-1": null }), CATALOG);
    expect(statusOf(rows, "cloudtrail-all-regions")).toBe("not_checked");
    expect(rows.find((r) => r.id === "cloudtrail-all-regions")?.agentsWithoutData).toEqual([
      "security-scanner",
    ]);
  });

  it("reports not_checked when the agent is not deployed at all", () => {
    const rows = rollupPractices([], CATALOG);
    expect(statusOf(rows, "cloudtrail-all-regions")).toBe("not_checked");
  });

  it("treats a check absent from a region's list as not applicable there, not as a failure", () => {
    const rows = rollupPractices(
      source({
        "us-east-1": [pass("cloudtrail_posture")],
        "eu-west-1": [pass("guardduty_enabled")],
      }),
      CATALOG,
    );
    expect(statusOf(rows, "cloudtrail-all-regions")).toBe("in_place");
    expect(rows.find((r) => r.id === "cloudtrail-all-regions")?.states).toHaveLength(1);
  });

  it("mixes: one agent with data, one without, is still not_checked for its own row", () => {
    const rows = rollupPractices(
      source({ "us-east-1": [pass("cloudtrail_posture")] }),
      [
        ...CATALOG,
        {
          id: "backups-on",
          label: "Backups are retained",
          why: "w",
          pillarId: "availability",
          checks: [{ agent: "reliability-scanner", check: "rds_backups" }],
          references: [],
        },
      ],
    );
    expect(statusOf(rows, "cloudtrail-all-regions")).toBe("in_place");
    expect(statusOf(rows, "backups-on")).toBe("not_checked");
  });
});

describe("summarizePractices", () => {
  it("counts each status once", () => {
    const rows = rollupPractices(
      source({ "us-east-1": [pass("cloudtrail_posture"), fail("guardduty_enabled")] }),
      CATALOG,
    );
    expect(summarizePractices(rows)).toEqual({
      inPlace: 1,
      gaps: 1,
      accepted: 0,
      notVerified: 0,
      notChecked: 0,
    });
  });
});

describe("groupPracticesByPillar", () => {
  it("orders groups by OVERVIEW_PILLAR_ORDER and sorts gaps first within a group", () => {
    const rows = rollupPractices(
      source({ "us-east-1": [pass("cloudtrail_posture"), fail("guardduty_enabled")] }),
      CATALOG,
    );
    const [security] = groupPracticesByPillar(rows);
    expect(security?.pillarId).toBe("security");
    expect(security?.rows.map((r) => r.id)).toEqual([
      "threat-detection-on",
      "cloudtrail-all-regions",
    ]);
  });

  it("puts the worst gap first, one with no severity last, then goes by name", () => {
    const base = rollupPractices(source({ "us-east-1": [fail("guardduty_enabled")] }), CATALOG).find(
      (r) => r.status === "gap",
    )!;
    const gap = (label: string, worstSeverity: "high" | "low" | null) => ({
      ...base,
      id: label,
      label,
      states: base.states.map((s) => ({ ...s, worstSeverity })),
    });
    const rows = [gap("a", null), gap("b", "low"), gap("d", "high"), gap("c", "high")];
    expect(groupPracticesByPillar(rows)[0]?.rows.map((r) => r.label)).toEqual(["c", "d", "b", "a"]);
  });

  it("omits a pillar with no practices", () => {
    const rows = rollupPractices(source({ "us-east-1": [pass("cloudtrail_posture")] }), CATALOG);
    expect(groupPracticesByPillar(rows).map((g) => g.pillarId)).toEqual(["security"]);
  });
});

describe("checkNameOf", () => {
  it("reads the runner-owned check tag", () => {
    expect(checkNameOf({ tags: ["domain:detection", "check:cloudtrail_posture"] })).toBe(
      "cloudtrail_posture",
    );
    expect(checkNameOf({ tags: ["domain:detection"] })).toBeNull();
  });
});

import { applyLivePractices, agentRegionKey } from "./practices";
import type { Finding } from "./schema/findings";

function finding(id: string, check: string, suppressed: boolean): Finding {
  return {
    finding_id: id,
    severity: "high",
    title: id,
    description: "d",
    resource: { type: "aws:ec2:sg", ids: ["sg-1"] },
    evidence: {},
    recommendation: { summary: "s", confidence: "high", action_type: "manual_review" },
    tags: [`check:${check}`],
    metadata: { suppressed },
  };
}

describe("applyLivePractices", () => {
  const rows = () =>
    rollupPractices(source({ "us-east-1": [fail("cloudtrail_posture")] }), CATALOG);

  it("moves a gap to accepted when every live finding is suppressed", () => {
    const live = new Map([
      [agentRegionKey("security-scanner", "us-east-1"), [finding("f1", "cloudtrail_posture", true)]],
    ]);
    expect(statusOf(applyLivePractices(rows(), live), "cloudtrail-all-regions")).toBe("accepted");
  });

  it("moves accepted back to a gap when a suppression was deleted", () => {
    const baked = rollupPractices(source({ "us-east-1": [accepted("cloudtrail_posture")] }), CATALOG);
    const live = new Map([
      [agentRegionKey("security-scanner", "us-east-1"), [finding("f1", "cloudtrail_posture", false)]],
    ]);
    expect(statusOf(applyLivePractices(baked, live), "cloudtrail-all-regions")).toBe("gap");
  });

  it("stays a gap when only some findings are suppressed", () => {
    const live = new Map([
      [
        agentRegionKey("security-scanner", "us-east-1"),
        [finding("f1", "cloudtrail_posture", true), finding("f2", "cloudtrail_posture", false)],
      ],
    ]);
    expect(statusOf(applyLivePractices(rows(), live), "cloudtrail-all-regions")).toBe("gap");
  });

  it("never touches an errored check, because a suppression cannot verify one", () => {
    const baked = rollupPractices(source({ "us-east-1": [errored("cloudtrail_posture")] }), CATALOG);
    const live = new Map([
      [agentRegionKey("security-scanner", "us-east-1"), [finding("f1", "cloudtrail_posture", true)]],
    ]);
    expect(statusOf(applyLivePractices(baked, live), "cloudtrail-all-regions")).toBe("not_verified");
  });

  it("cannot manufacture in_place from any input", () => {
    const baked = rollupPractices(source({ "us-east-1": [fail("cloudtrail_posture")] }), CATALOG);
    for (const live of [
      new Map<string, Finding[]>(),
      new Map([[agentRegionKey("security-scanner", "us-east-1"), []]]),
      new Map([
        [agentRegionKey("security-scanner", "us-east-1"), [finding("f1", "cloudtrail_posture", true)]],
      ]),
    ]) {
      expect(statusOf(applyLivePractices(baked, live), "cloudtrail-all-regions")).not.toBe("in_place");
    }
  });

  it("leaves a passing check alone, since a pass has no findings to suppress", () => {
    const baked = rollupPractices(source({ "us-east-1": [pass("cloudtrail_posture")] }), CATALOG);
    const live = new Map([
      [agentRegionKey("security-scanner", "us-east-1"), [finding("f1", "cloudtrail_posture", true)]],
    ]);
    expect(statusOf(applyLivePractices(baked, live), "cloudtrail-all-regions")).toBe("in_place");
  });

  it("does not mutate its input", () => {
    const baked = rows();
    const live = new Map([
      [agentRegionKey("security-scanner", "us-east-1"), [finding("f1", "cloudtrail_posture", true)]],
    ]);
    applyLivePractices(baked, live);
    expect(baked[0]?.status).toBe("gap");
  });
});

// A minimal AggregatedFinding-shaped fixture: findingsForPractice only reads agentId + tags.
function agg(id: string, agentId: string, check: string) {
  return { finding_id: id, agentId, tags: [`check:${check}`] };
}

describe("findingsForPractice", () => {
  it("keeps only findings matching one of the practice's backing (agent, check) pairs", () => {
    const findings = [
      agg("f1", "security-scanner", "cloudtrail_posture"),
      agg("f2", "security-scanner", "guardduty_enabled"),
      agg("f3", "security-scanner", "guardduty_feature_coverage"),
    ];
    expect(findingsForPractice(findings, "cloudtrail-all-regions", CATALOG).map((f) => f.finding_id)).toEqual([
      "f1",
    ]);
  });

  it("unions every backing check when a practice has more than one", () => {
    const findings = [
      agg("f1", "security-scanner", "cloudtrail_posture"),
      agg("f2", "security-scanner", "guardduty_enabled"),
      agg("f3", "security-scanner", "guardduty_feature_coverage"),
    ];
    expect(
      findingsForPractice(findings, "threat-detection-on", CATALOG).map((f) => f.finding_id),
    ).toEqual(["f2", "f3"]);
  });

  it("matches on (agent, check) together, so a same-named check on a DIFFERENT agent never leaks in", () => {
    const catalog = [
      ...CATALOG,
      {
        id: "external-access-analyzed",
        label: "l",
        why: "w",
        pillarId: "security",
        checks: [{ agent: "iam-auditor", check: "cloudtrail_posture" }],
        references: [],
      },
    ];
    // Same check NAME as cloudtrail-all-regions's backing check, but a different agent.
    const findings = [agg("f1", "iam-auditor", "cloudtrail_posture")];
    expect(findingsForPractice(findings, "cloudtrail-all-regions", catalog)).toEqual([]);
    expect(findingsForPractice(findings, "external-access-analyzed", catalog).map((f) => f.finding_id)).toEqual([
      "f1",
    ]);
  });

  it("excludes a finding with no check: tag at all", () => {
    const findings = [{ finding_id: "f1", agentId: "security-scanner", tags: ["domain:detection"] }];
    expect(findingsForPractice(findings, "cloudtrail-all-regions", CATALOG)).toEqual([]);
  });

  // THE fail-closed guard: an unrecognized (stale, mistyped) id must resolve to nothing, never to
  // the unfiltered input, or a broken link would silently show everything again.
  it("resolves an unrecognized practice id to an empty array, never the unfiltered input", () => {
    const findings = [agg("f1", "security-scanner", "cloudtrail_posture")];
    expect(findingsForPractice(findings, "no-such-practice", CATALOG)).toEqual([]);
  });

  it("does not mutate its input", () => {
    const findings = [agg("f1", "security-scanner", "cloudtrail_posture")];
    findingsForPractice(findings, "cloudtrail-all-regions", CATALOG);
    expect(findings).toHaveLength(1);
  });
});

import { everyPracticeUnchecked } from "./practices";

describe("everyPracticeUnchecked", () => {
  it("is true only when nothing anywhere reported a check", () => {
    expect(everyPracticeUnchecked(rollupPractices(source({ "us-east-1": null }), CATALOG))).toBe(true);
    expect(
      everyPracticeUnchecked(rollupPractices(source({ "us-east-1": [pass("cloudtrail_posture")] }), CATALOG)),
    ).toBe(false);
  });

  it("is false for an empty catalog, which is a build problem and not an upgrade problem", () => {
    expect(everyPracticeUnchecked([])).toBe(false);
  });
});

describe("the needs-attention filter", () => {
  it("keeps gaps and not-verified rows and drops the rest", () => {
    const rows = rollupPractices(
      source({ "us-east-1": [pass("cloudtrail_posture"), fail("guardduty_enabled")] }),
      CATALOG,
    );
    const filtered = rows.filter((r) => r.status === "gap" || r.status === "not_verified");
    expect(filtered.map((r) => r.id)).toEqual(["threat-detection-on"]);
  });

  it("summarizes the complete set, not the filtered one", () => {
    const rows = rollupPractices(
      source({ "us-east-1": [pass("cloudtrail_posture"), fail("guardduty_enabled")] }),
      CATALOG,
    );
    expect(summarizePractices(rows).inPlace).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// applyLivePractices must follow the info-severity rule that build_check_results
// (shared/opsybots_agents/.../scanning.py) applies when it BAKES a status, or the overlay could
// disagree with the very run it overlays.

function severityFinding(
  id: string,
  check: string,
  severity: Finding["severity"],
  suppressed: boolean,
  originalSeverity?: Finding["severity"],
): Finding {
  return {
    ...finding(id, check, suppressed),
    severity,
    // An ack suppression coerces the stored severity to info and records what it was; that is
    // exactly the shape suppressions.py writes and the display overlay preserves.
    metadata: originalSeverity
      ? { suppressed, suppression: { mode: "ack", original_severity: originalSeverity } }
      : { suppressed },
  };
}

describe("applyLivePractices and info-severity findings", () => {
  const key = agentRegionKey("security-scanner", "us-east-1");
  const bakedAccepted = () =>
    rollupPractices(source({ "us-east-1": [accepted("cloudtrail_posture")] }), CATALOG);
  const bakedFail = () =>
    rollupPractices(source({ "us-east-1": [fail("cloudtrail_posture")] }), CATALOG);

  // The root-user-protected case: on an Organizations member account with root credentials
  // removed, iam-auditor emits iam-root-recent-login at info unconditionally, beside a suppressed
  // critical. The agent bakes `accepted`; treating the info finding as evidence rendered Gap.
  it("keeps a baked accepted row accepted when the check also emitted a genuine info finding", () => {
    const live = new Map([
      [
        key,
        [
          severityFinding("info-1", "cloudtrail_posture", "info", false),
          severityFinding("crit-1", "cloudtrail_posture", "info", true, "critical"),
        ],
      ],
    ]);
    expect(statusOf(applyLivePractices(bakedAccepted(), live), "cloudtrail-all-regions")).toBe(
      "accepted",
    );
  });

  it("lets a fresh suppression take effect even when an unsuppressed info finding shares the check", () => {
    const live = new Map([
      [
        key,
        [
          severityFinding("high-1", "cloudtrail_posture", "high", true),
          severityFinding("info-1", "cloudtrail_posture", "info", false),
        ],
      ],
    ]);
    expect(statusOf(applyLivePractices(bakedFail(), live), "cloudtrail-all-regions")).toBe(
      "accepted",
    );
  });

  it("counts only actionable findings, so an info finding cannot inflate a failing row's count", () => {
    const live = new Map([
      [
        key,
        [
          severityFinding("high-1", "cloudtrail_posture", "high", false),
          severityFinding("info-1", "cloudtrail_posture", "info", false),
        ],
      ],
    ]);
    const row = applyLivePractices(bakedFail(), live).find((r) => r.id === "cloudtrail-all-regions");
    expect(row?.states[0]?.status).toBe("fail");
    expect(row?.states[0]?.findingsCount).toBe(1);
  });

  it("counts only actionable findings on an accepted state too", () => {
    const live = new Map([
      [
        key,
        [
          severityFinding("crit-1", "cloudtrail_posture", "info", true, "critical"),
          severityFinding("info-1", "cloudtrail_posture", "info", false),
        ],
      ],
    ]);
    const row = applyLivePractices(bakedFail(), live).find((r) => r.id === "cloudtrail-all-regions");
    expect(row?.states[0]?.status).toBe("accepted");
    expect(row?.states[0]?.findingsCount).toBe(1);
  });

  // THE reason the predicate reads EFFECTIVE severity rather than the stored one: an ack
  // suppression writes "info" onto the stored finding, so a plain severity !== "info" filter
  // would treat a DELETED suppression's finding as informational and leave the row green.
  it("moves accepted back to a gap when an ack suppression was deleted, despite the stored info severity", () => {
    const live = new Map([
      [key, [severityFinding("crit-1", "cloudtrail_posture", "info", false, "critical")]],
    ]);
    expect(statusOf(applyLivePractices(bakedAccepted(), live), "cloudtrail-all-regions")).toBe(
      "gap",
    );
  });

  it("leaves a check whose live findings are ALL info exactly as the agent baked it", () => {
    const live = new Map([
      [key, [severityFinding("info-1", "cloudtrail_posture", "info", false)]],
    ]);
    expect(statusOf(applyLivePractices(bakedAccepted(), live), "cloudtrail-all-regions")).toBe(
      "accepted",
    );
    expect(statusOf(applyLivePractices(bakedFail(), live), "cloudtrail-all-regions")).toBe("gap");
  });
});

// ---------------------------------------------------------------------------
// A practice must not read in_place while one of its backing checks has never run anywhere. Four
// catalogued checks are planned only in us-east-1, so an account scanning only other regions would
// get a green tick over an unverified claim.

function notRunOf(rows: ReturnType<typeof rollupPractices>, id: string) {
  return rows.find((r) => r.id === id)?.checksNotRun.map((c) => c.check) ?? null;
}

describe("a backing check that ran in NO region", () => {
  it("prevents in_place and reads not_verified, even though its sibling passed", () => {
    const rows = rollupPractices(source({ "us-east-1": [pass("guardduty_enabled")] }), CATALOG);
    expect(statusOf(rows, "threat-detection-on")).toBe("not_verified");
    expect(notRunOf(rows, "threat-detection-on")).toEqual(["guardduty_feature_coverage"]);
  });

  it("names the agent and check so the row can say what went unverified", () => {
    const rows = rollupPractices(source({ "us-east-1": [pass("guardduty_enabled")] }), CATALOG);
    expect(rows.find((r) => r.id === "threat-detection-on")?.checksNotRun).toEqual([
      {
        agentId: "security-scanner",
        agentLabel: "Guardrail Auditor",
        check: "guardduty_feature_coverage",
      },
    ]);
  });

  // The genuinely-not-applicable case must behave EXACTLY as before: present somewhere, absent
  // from another region, is a plan difference and not a missing verification.
  it("leaves a check present in some regions and absent from others exactly as it was", () => {
    const rows = rollupPractices(
      source({
        "us-east-1": [pass("guardduty_enabled"), pass("guardduty_feature_coverage")],
        "eu-west-1": [pass("guardduty_enabled")],
      }),
      CATALOG,
    );
    expect(statusOf(rows, "threat-detection-on")).toBe("in_place");
    expect(notRunOf(rows, "threat-detection-on")).toEqual([]);
  });

  it("is outranked by a real gap, since an unverified check cannot soften a known failure", () => {
    const rows = rollupPractices(source({ "us-east-1": [fail("guardduty_enabled")] }), CATALOG);
    expect(statusOf(rows, "threat-detection-on")).toBe("gap");
  });

  it("outranks accepted, matching how an errored check already ranks", () => {
    const rows = rollupPractices(source({ "us-east-1": [accepted("guardduty_enabled")] }), CATALOG);
    expect(statusOf(rows, "threat-detection-on")).toBe("not_verified");
  });

  // An agent reporting NOTHING is a different fact from an agent reporting without this check.
  it("stays not_checked when the agent reported no check data at all", () => {
    const nullRuns = rollupPractices(source({ "us-east-1": null }), CATALOG);
    expect(statusOf(nullRuns, "threat-detection-on")).toBe("not_checked");
    expect(notRunOf(nullRuns, "threat-detection-on")).toEqual([]);

    const notDeployed = rollupPractices([], CATALOG);
    expect(statusOf(notDeployed, "threat-detection-on")).toBe("not_checked");
    expect(notRunOf(notDeployed, "threat-detection-on")).toEqual([]);
  });

  it("keeps everyPracticeUnchecked true for a fleet that predates the field", () => {
    expect(everyPracticeUnchecked(rollupPractices(source({ "us-east-1": null }), CATALOG))).toBe(
      true,
    );
  });

  it("survives the live overlay, which still cannot manufacture an in_place", () => {
    const rows = rollupPractices(source({ "us-east-1": [pass("guardduty_enabled")] }), CATALOG);
    const live = new Map([
      [agentRegionKey("security-scanner", "us-east-1"), [finding("f1", "guardduty_enabled", true)]],
    ]);
    expect(statusOf(applyLivePractices(rows, live), "threat-detection-on")).toBe("not_verified");
  });
});

// ---------------------------------------------------------------------------
// A practice backed by MORE THAN ONE agent (#499).
//
// external-access-analyzed is the one catalogued practice in this shape, and before this a
// customer running security-scanner but not iam-auditor read "In place" over a claim two of its
// three checks supported and the third had never been asked.
// ---------------------------------------------------------------------------

const MULTI_AGENT: GeneratedPractice[] = [
  {
    id: "external-access-analyzed",
    label: "External access is analyzed",
    why: "Nothing tells you what is reachable from outside the account.",
    pillarId: "security",
    checks: [
      { agent: "security-scanner", check: "access_analyzer_enabled" },
      { agent: "security-scanner", check: "resource_policy_exposure" },
      { agent: "iam-auditor", check: "access_analyzer" },
    ],
    references: [],
  },
];

function twoAgents(
  security: CheckResult[] | null,
  iam: CheckResult[] | null | "absent",
): PracticeSource[] {
  const sources: PracticeSource[] = [
    {
      agentId: "security-scanner",
      displayName: "Guardrail Auditor",
      regionRuns: [{ scope: { aws_region: "us-east-1" }, checks: security }],
    },
  ];
  if (iam !== "absent") {
    sources.push({
      agentId: "iam-auditor",
      displayName: "Access Auditor",
      regionRuns: [{ scope: { aws_region: "us-east-1" }, checks: iam }],
    });
  }
  return sources;
}

const SEC_BOTH_PASS = [pass("access_analyzer_enabled"), pass("resource_policy_exposure")];

describe("a practice backed by more than one agent", () => {
  it("does NOT read in_place when a backing agent is not deployed at all", () => {
    const rows = rollupPractices(twoAgents(SEC_BOTH_PASS, "absent"), MULTI_AGENT);
    expect(statusOf(rows, "external-access-analyzed")).toBe("not_verified");
    expect(rows[0]?.agentsWithoutData).toEqual(["iam-auditor"]);
  });

  it("does NOT read in_place when a backing agent reported no check data", () => {
    const rows = rollupPractices(twoAgents(SEC_BOTH_PASS, null), MULTI_AGENT);
    expect(statusOf(rows, "external-access-analyzed")).toBe("not_verified");
    expect(rows[0]?.agentsWithoutData).toEqual(["iam-auditor"]);
  });

  it("reads in_place only once EVERY backing agent has reported a pass", () => {
    const rows = rollupPractices(
      twoAgents(SEC_BOTH_PASS, [pass("access_analyzer")]),
      MULTI_AGENT,
    );
    expect(statusOf(rows, "external-access-analyzed")).toBe("in_place");
    expect(rows[0]?.agentsWithoutData).toEqual([]);
  });

  // A known failure is not made less true by a second agent being silent.
  it("still reads gap when a reporting agent failed and another is missing", () => {
    const rows = rollupPractices(
      twoAgents([fail("access_analyzer_enabled"), pass("resource_policy_exposure")], "absent"),
      MULTI_AGENT,
    );
    expect(statusOf(rows, "external-access-analyzed")).toBe("gap");
  });

  // THE GUARD. Downgrading on agentsWithoutData must not swallow the pre-field fleet case, which
  // is what routes a customer to the upgrade page instead of painting the catalog red.
  it("keeps not_checked, and everyPracticeUnchecked, when NO backing agent reported", () => {
    const rows = rollupPractices(twoAgents(null, null), MULTI_AGENT);
    expect(statusOf(rows, "external-access-analyzed")).toBe("not_checked");
    expect(everyPracticeUnchecked(rows)).toBe(true);
  });

  it("keeps not_checked when NO backing agent is deployed", () => {
    const rows = rollupPractices([], MULTI_AGENT);
    expect(statusOf(rows, "external-access-analyzed")).toBe("not_checked");
    expect(everyPracticeUnchecked(rows)).toBe(true);
  });

  // applyLivePractices rebuilds the status, so it has to carry the same input or a live overlay
  // would quietly promote the row back to in_place on the next suppression change.
  it("survives the live overlay: a suppression cannot promote it to in_place", () => {
    const rows = rollupPractices(twoAgents(SEC_BOTH_PASS, "absent"), MULTI_AGENT);
    const live = applyLivePractices(rows, new Map());
    expect(live[0]?.status).toBe("not_verified");
  });
});

describe("gapEvidence", () => {
  const state = (over: Partial<PracticeCheckState> = {}): PracticeCheckState => ({
    agentId: "security-scanner",
    agentLabel: "Guardrail Auditor",
    check: "s3_posture",
    region: "us-east-1",
    status: "fail",
    findingsCount: 2,
    worstSeverity: "high",
    ...over,
  });

  it("sums the findings behind every FAILING check, across regions", () => {
    const row = {
      states: [state(), state({ region: "us-west-2", findingsCount: 3 })],
    } as PracticeRow;
    expect(gapEvidence(row).findingsCount).toBe(5);
  });

  it("takes the worst severity across those checks, not the first", () => {
    const row = {
      states: [
        state({ worstSeverity: "low" }),
        state({ region: "eu-west-1", worstSeverity: "critical" }),
      ],
    } as PracticeRow;
    expect(gapEvidence(row).worstSeverity).toBe("critical");
  });

  it("counts only failing checks, so a passing region does not inflate the number", () => {
    // A practice can pass in one region and fail in another. The count is evidence for the GAP.
    const row = {
      states: [
        state(),
        state({ region: "us-west-2", status: "pass", findingsCount: 0, worstSeverity: null }),
      ],
    } as PracticeRow;
    expect(gapEvidence(row).findingsCount).toBe(2);
  });

  it("reports no severity when nothing failed", () => {
    const row = {
      states: [state({ status: "pass", findingsCount: 0, worstSeverity: null })],
    } as PracticeRow;
    expect(gapEvidence(row)).toEqual({ findingsCount: 0, worstSeverity: null });
  });
});

describe("splitGroupRows", () => {
  const row = (status: PracticeStatus, id: string) => ({ id, status }) as PracticeRow;

  it("opens the actionable rows and collapses the rest", () => {
    const { open, collapsed } = splitGroupRows([
      row("in_place", "a"),
      row("gap", "b"),
      row("not_verified", "c"),
      row("accepted", "d"),
      row("not_checked", "e"),
    ]);
    expect(open.map((r) => r.id)).toEqual(["b", "c"]);
    expect(collapsed.map((r) => r.id)).toEqual(["a", "d", "e"]);
  });

  it("preserves the incoming order within each half, which is already gaps-first", () => {
    // groupPracticesByPillar sorts by SORT_RANK then label; splitting must not resort.
    const { open } = splitGroupRows([row("not_verified", "c"), row("gap", "b")]);
    expect(open.map((r) => r.id)).toEqual(["c", "b"]);
  });

  it("returns an empty open half for a fully healthy pillar", () => {
    const { open, collapsed } = splitGroupRows([row("in_place", "a")]);
    expect(open).toEqual([]);
    expect(collapsed.map((r) => r.id)).toEqual(["a"]);
  });
});

describe("practiceForCheck", () => {
  it("finds the practice a finding's check backs", () => {
    // The exact reverse of findingsForPractice, matched on (agentId, check) TOGETHER for the same
    // reason: two agents may reuse a check name for unrelated things.
    const p = practiceForCheck("security-scanner", ["check:cloudtrail_posture", "prod"]);
    expect(p?.id).toBe("cloudtrail-all-regions");
    expect(p?.label).toBeTruthy();
  });

  it("returns null when the finding carries no check tag", () => {
    expect(practiceForCheck("security-scanner", ["prod"])).toBeNull();
  });

  it("returns null when the check belongs to a different agent", () => {
    expect(practiceForCheck("cost-watchdog", ["check:cloudtrail_posture"])).toBeNull();
  });

  it("returns null for a check no catalogued practice backs", () => {
    expect(practiceForCheck("security-scanner", ["check:not_catalogued_at_all"])).toBeNull();
  });
});

// ---- #903: refused reads ----
describe("unread (refused reads)", () => {
  const refused = (name: string, unread: Record<string, number> | null): CheckResult => ({
    name,
    status: "error",
    findings_count: 0,
    error_kind: "AccessDenied",
    unread,
  });

  it("rollupPractices copies unread onto the state, and leaves it undefined when absent", () => {
    const rows = rollupPractices(
      source({
        "us-east-1": [refused("cloudtrail_posture", { "s3:GetBucketVersioning": 2 })],
        "eu-west-1": [errored("cloudtrail_posture")],
      }),
      CATALOG,
    );
    const states = rows.find((r) => r.id === "cloudtrail-all-regions")!.states;
    expect(states.find((s) => s.region === "us-east-1")?.unread).toEqual({
      "s3:GetBucketVersioning": 2,
    });
    expect(states.find((s) => s.region === "eu-west-1")?.unread).toBeUndefined();
  });

  it("refusedActions sums across regions, sorting regions and actions", () => {
    const rows = rollupPractices(
      source({
        "us-east-1": [refused("cloudtrail_posture", { "s3:GetBucketVersioning": 2, "a:B": 1 })],
        "eu-west-1": [refused("cloudtrail_posture", { "s3:GetBucketVersioning": 1 })],
      }),
      CATALOG,
    );
    expect(refusedActions(rows[0]!)).toEqual([
      { action: "a:B", count: 1, regions: ["us-east-1"] },
      { action: "s3:GetBucketVersioning", count: 3, regions: ["eu-west-1", "us-east-1"] },
    ]);
  });

  it("names only the reporting region when another region has unread: null", () => {
    const rows = rollupPractices(
      source({
        "us-east-1": [refused("cloudtrail_posture", null)],
        "eu-west-1": [refused("cloudtrail_posture", { "a:B": 4 })],
      }),
      CATALOG,
    );
    const row = rows[0]!;
    expect(row.status).toBe("not_verified");
    expect(refusedActions(row)).toEqual([{ action: "a:B", count: 4, regions: ["eu-west-1"] }]);
  });

  it("refusedActions skips an entry whose count is below 1", () => {
    const rows = rollupPractices(
      source({ "us-east-1": [refused("cloudtrail_posture", { "a:B": 0, "c:D": 2 })] }),
      CATALOG,
    );
    expect(refusedActions(rows[0]!)).toEqual([{ action: "c:D", count: 2, regions: ["us-east-1"] }]);
  });

  const withUnread = () =>
    rollupPractices(
      source({
        "us-east-1": [{ ...fail("cloudtrail_posture"), unread: { "a:B": 1 } }],
      }),
      CATALOG,
    );
  const key = agentRegionKey("security-scanner", "us-east-1");

  it("a refused fail with every actionable finding suppressed becomes error, not accepted", () => {
    const out = applyLivePractices(
      withUnread(),
      new Map([[key, [finding("f1", "cloudtrail_posture", true)]]]),
    );
    expect(out[0]?.states[0]?.status).toBe("error");
    expect(out[0]?.states[0]?.findingsCount).toBe(0);
    expect(out[0]?.status).toBe("not_verified");
    expect(refusedActions(out[0]!)).toEqual([{ action: "a:B", count: 1, regions: ["us-east-1"] }]);
  });

  it("a refused fail with one unsuppressed finding stays a gap", () => {
    const out = applyLivePractices(
      withUnread(),
      new Map([
        [key, [finding("f1", "cloudtrail_posture", true), finding("f2", "cloudtrail_posture", false)]],
      ]),
    );
    expect(out[0]?.status).toBe("gap");
  });

  it("a fail without unread still becomes accepted", () => {
    const out = applyLivePractices(
      rollupPractices(source({ "us-east-1": [fail("cloudtrail_posture")] }), CATALOG),
      new Map([[key, [finding("f1", "cloudtrail_posture", true)]]]),
    );
    expect(out[0]?.status).toBe("accepted");
  });
});
