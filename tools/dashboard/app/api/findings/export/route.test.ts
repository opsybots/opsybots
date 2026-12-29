// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

const gatherLatestFindings = vi.fn();
const gatherSuppressions = vi.fn();
const resolveTenant = vi.fn();

vi.mock("@/lib/findings-source", () => ({
  gatherLatestFindings: (...a: unknown[]) => gatherLatestFindings(...a),
  gatherSuppressions: (...a: unknown[]) => gatherSuppressions(...a),
}));
vi.mock("@/lib/tenancy/request-context", () => ({ resolveRequestContext: async () => ({ bucket: "b" }) }));
vi.mock("@/lib/tenancy/current-tenant", () => ({
  resolveTenant: (...a: unknown[]) => resolveTenant(...a),
}));

const { GET } = await import("@/app/api/findings/export/route");
const { AwsAccessError } = await import("@/lib/aws/s3");
const { NoAccessError } = await import("@/lib/auth/errors");

const TENANT = { tenantId: "t-1" };

function mkRef(agentId: string, n: number, severity = "high") {
  return {
    agentId,
    run: {
      schema_version: "1.0",
      agent_id: agentId,
      agent_version: "1.0.0",
      run_id: "run-a",
      run_started_at: "2026-07-29T00:00:00Z",
      run_completed_at: "2026-07-29T00:05:00Z",
      run_status: "success",
      scope: { aws_account_id: "1", aws_region: "us-east-1", environment: "prod" },
      summary: {
        findings_count: n,
        severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        headline: "h",
      },
      metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 0 },
      findings: Array.from({ length: n }, (_, i) => ({
        finding_id: `${agentId}-f-${i}`,
        severity,
        title: `t-${i}`,
        description: "d",
        resource: { type: "aws:s3:bucket", ids: [`r-${i}`], region: "us-east-1", total_count: 1 },
        evidence: {},
        recommendation: {
          summary: "s",
          estimated_impact_usd_monthly: null,
          confidence: "high",
          action_type: "manual_review",
        },
        tags: [] as string[],
        metadata: null,
      })),
    },
  };
}

function req(qs = "") {
  return new Request(`https://dash.example.com/api/findings/export${qs}`);
}

describe("GET /api/findings/export", () => {
  beforeEach(() => {
    gatherLatestFindings.mockReset();
    gatherSuppressions.mockReset().mockResolvedValue({});
    resolveTenant.mockReset().mockResolvedValue(TENANT);
  });

  // /api/* sits outside the (app) group, so this route's own resolveTenant is the only thing between
  // a signed-in outsider and the complete findings set. Such a caller used to fall through resolveRequestContext
  // uncaught, 500ing. Moving resolveTenant/resolveRequestContext inside the try/catch answers it
  // cleanly instead.
  it("answers a caller with no tenant membership cleanly, not with a 500", async () => {
    resolveTenant.mockRejectedValue(new NoAccessError("user has no tenant membership"));

    const res = await GET(req());

    expect(res.status).toBe(404);
    expect(gatherLatestFindings).not.toHaveBeenCalled();
  });

  it("exports the COMPLETE set, well past the page cap", async () => {
    gatherLatestFindings.mockResolvedValue([mkRef("threat-scanner", 2500)]);
    const body = await (await GET(req())).text();
    // header + 2500 data rows
    expect(body.trimEnd().split("\r\n")).toHaveLength(2501);
  });

  it("applies the same filters the explorer sends", async () => {
    gatherLatestFindings.mockResolvedValue([
      mkRef("threat-scanner", 10, "critical"),
      mkRef("cost-watchdog", 5, "low"),
    ]);
    const body = await (await GET(req("?severity=critical"))).text();
    expect(body.trimEnd().split("\r\n")).toHaveLength(11);
  });

  it("leaves the informational ones out unless the page is showing them", async () => {
    gatherLatestFindings.mockResolvedValue([mkRef("a", 3, "high"), mkRef("b", 2, "info")]);
    const rows = async (qs: string) => (await (await GET(req(qs))).text()).trimEnd().split("\r\n").length - 1;
    expect(await rows("")).toBe(3);
    expect(await rows("?showInfo=1")).toBe(5);
    expect(await rows("?severity=info")).toBe(2);
  });

  it("ignores a bogus severity rather than filtering everything out", async () => {
    gatherLatestFindings.mockResolvedValue([mkRef("threat-scanner", 7)]);
    const body = await (await GET(req("?severity=notaseverity"))).text();
    expect(body.trimEnd().split("\r\n")).toHaveLength(8);
  });

  // Mirrors app/(app)/findings/page.tsx: exporting from a
  // practice-scoped view must export that same scope, never the whole account. Uses a real
  // catalog id (cloudtrail-all-regions -> security-scanner/cloudtrail_posture) so this exercises
  // the actual production mapping, not a test-only one.
  it("scopes the export to a practice's backing check via ?practice=", async () => {
    const backing = mkRef("security-scanner", 3);
    backing.run.findings.forEach((f) => (f.tags = ["check:cloudtrail_posture"]));
    const other = mkRef("security-scanner", 4);
    other.run.findings.forEach((f, i) => {
      f.finding_id = `other-${i}`;
      f.tags = ["check:guardduty_enabled"];
    });
    gatherLatestFindings.mockResolvedValue([backing, other]);

    const body = await (await GET(req("?practice=cloudtrail-all-regions"))).text();
    expect(body.trimEnd().split("\r\n")).toHaveLength(4); // header + 3 backing-check rows
  });

  it("ignores an unrecognized practice id by exporting nothing, never the whole account", async () => {
    gatherLatestFindings.mockResolvedValue([mkRef("threat-scanner", 5)]);
    const body = await (await GET(req("?practice=no-such-practice"))).text();
    expect(body.trimEnd().split("\r\n")).toHaveLength(1); // header only
  });

  it("sends a downloadable CSV with a BOM", async () => {
    gatherLatestFindings.mockResolvedValue([mkRef("threat-scanner", 1)]);
    const res = await GET(req());
    expect(res.headers.get("content-type")).toContain("text/csv");
    expect(res.headers.get("content-disposition")).toContain("attachment");
    // Checked on the raw bytes, not res.text(): the Fetch spec's UTF-8 decode used by
    // text() strips a leading BOM by design (verified directly against Node's Response,
    // independent of this test file), so it can never observe one. The actual response
    // bytes, which is what a browser saves to disk, do carry it.
    const bytes = new Uint8Array(await res.arrayBuffer());
    expect([bytes[0], bytes[1], bytes[2]]).toEqual([0xef, 0xbb, 0xbf]);
  });

  it("answers a broken cross-account role with a readable error, not a throw", async () => {
    gatherLatestFindings.mockRejectedValue(
      new AwsAccessError("s3://acct-bucket/", "AccessDenied", "not authorized to perform s3:ListBucket"),
    );
    const res = await GET(req());
    expect(res.status).not.toBe(200);
    const body = await res.text();
    expect(body).toContain("AccessDenied");
    expect(body).toContain("not authorized to perform s3:ListBucket");
  });
});
