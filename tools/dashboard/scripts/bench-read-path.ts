// SPDX-License-Identifier: Apache-2.0
/**
 * Read-path benchmark. Serves synthetic run documents from a local HTTP endpoint that the
 * real S3 client talks to, so the measured path is the production one: SDK stream collection,
 * transformToString, JSON.parse, Zod. Costs nothing and needs no AWS credentials.
 *
 * The FindingsSource seam is deliberately NOT used: FindingsSource.fetchRun returns an
 * already-parsed AgentRun, which would bypass the exact parse cost being measured.
 *
 * Three variants run over the same corpus so the table separates the two independent wins
 * (header-tier parsing and covering fetch) instead of hiding either inside an aggregate number:
 *   - full-window-full-parse: the original path (fetchRuns over the whole capped window).
 *   - full-window-header-parse: same fetch count, header tier instead of full AgentRun parse.
 *   - covering-header-parse: header tier, stops once every deployed region is covered.
 */
import { createServer, type Server } from "node:http";
import { S3Client } from "@aws-sdk/client-s3";
import { fetchRuns, fetchRunHeaders } from "@/lib/aws/s3";
import { fetchCovering, deployedRegions } from "@/lib/agent-runs";
import { clientsFor, type AccountContext } from "@/lib/aws/client";

interface Scenario {
  name: string;
  agents: number;
  regions: number;
  findingsPerRun: number;
  runsPerAgent: number;
}

const SCENARIOS: Scenario[] = [
  { name: "1-region small", agents: 9, regions: 1, findingsPerRun: 20, runsPerAgent: 15 },
  { name: "4-region noisy", agents: 9, regions: 4, findingsPerRun: 1500, runsPerAgent: 15 },
];

function mkFinding(i: number) {
  return {
    finding_id: `f-${i}`,
    severity: "high",
    title: "t".repeat(60),
    description: "d".repeat(400),
    resource: {
      type: "AWS::EC2::Instance",
      ids: Array.from({ length: 20 }, (_, j) => `i-${i}-${j}`),
      region: "us-east-1",
      total_count: 20,
    },
    evidence: { query: "q".repeat(80), raw: { a: 1, b: [1, 2, 3] }, s3_ref: null },
    recommendation: {
      summary: "s".repeat(200),
      estimated_impact_usd_monthly: 12.5,
      confidence: "high",
      action_type: "manual_review",
    },
    tags: ["domain:threats", "prod"],
    metadata: { x: 1 },
  };
}

function mkRun(agentId: string, region: string, n: number, findings: number) {
  const iso = new Date(Date.UTC(2026, 6, 1 + (n % 27))).toISOString();
  return {
    schema_version: "1.0",
    agent_id: agentId,
    agent_version: "0.15.0",
    run_id: `01J${String(n).padStart(6, "0")}`,
    run_started_at: iso,
    run_completed_at: iso,
    run_status: "success",
    run_error: null,
    scope: { aws_account_id: "111111111111", aws_region: region, environment: "prod" },
    summary: {
      findings_count: findings,
      severity_counts: { critical: 1, high: 2, medium: 3, low: 4, info: 5 },
      headline: "Identified $120/mo. 3 actionable.",
    },
    metrics: { tokens_input: 1, tokens_output: 2, model_cost_usd: 0.1, duration_seconds: 3 },
    findings: Array.from({ length: findings }, (_, i) => mkFinding(i)),
  };
}

const REGION_POOL = ["us-east-1", "us-west-2", "eu-west-1", "ap-southeast-2"];

interface StoredObject {
  body: string;
  /** Precomputed once per corpus build, not recomputed per GET, so this stub's own overhead
   *  (a Buffer.byteLength scan of a large body) isn't counted inside the measured cpuMs. */
  length: number;
}

/** In-memory object store: key -> serialized body. Also counts GETs, the metric that matters most. */
function buildCorpus(s: Scenario) {
  const objects = new Map<string, StoredObject>();
  const keysByAgent = new Map<string, string[]>();
  for (let a = 0; a < s.agents; a++) {
    const agentId = `agent-${a}`;
    const keys: string[] = [];
    for (let n = 0; n < s.runsPerAgent; n++) {
      const region = REGION_POOL[n % s.regions]!;
      const key = `agent_id=${agentId}/account_id=111111111111/year=2026/month=07/day=${String((n % 27) + 1).padStart(2, "0")}/run_id=01J${String(n).padStart(6, "0")}.json`;
      const body = JSON.stringify(mkRun(agentId, region, n, s.findingsPerRun));
      objects.set(key, { body, length: Buffer.byteLength(body) });
      keys.push(key);
    }
    keysByAgent.set(agentId, keys);
  }
  return { objects, keysByAgent };
}

function startStub(
  objects: Map<string, StoredObject>,
  counters: { gets: number },
): Promise<{ server: Server; port: number }> {
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    // Path-style: /<bucket>/<key>
    const key = decodeURIComponent(url.pathname.replace(/^\/[^/]+\//, ""));
    const entry = objects.get(key);
    if (!entry) {
      res.writeHead(404, { "content-type": "application/xml" });
      res.end("<Error><Code>NoSuchKey</Code></Error>");
      return;
    }
    counters.gets++;
    res.writeHead(200, {
      "content-type": "application/json",
      "content-length": String(entry.length),
    });
    res.end(entry.body);
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      resolve({ server, port });
    });
  });
}

export function stubClient(port: number): S3Client {
  return new S3Client({
    region: "us-east-1",
    endpoint: `http://127.0.0.1:${port}`,
    forcePathStyle: true,
    credentials: { accessKeyId: "bench", secretAccessKey: "bench" },
  });
}

export { buildCorpus, startStub, SCENARIOS, type Scenario };

/**
 * clientsFor() gives a fully-typed AccountClients (lambda/eventbridge/sts included), so
 * overriding just `s3` keeps the whole AccountContext structurally checked instead of casting
 * it away. The non-s3 clients are never invoked in this benchmark, so pointing them at real AWS
 * endpoints is harmless.
 */
function ctxFor(port: number, bucket = "bench-bucket"): AccountContext {
  return {
    accountId: "111111111111",
    label: "bench",
    region: "us-east-1",
    resourcePrefix: "bench",
    bucket,
    clients: { ...clientsFor({ region: "us-east-1" }), s3: stubClient(port) },
  };
}

type Variant =
  | "full-window-full-parse"
  | "full-window-header-parse"
  | "covering-header-parse"
  | "covering-full-parse";

const VARIANTS: Variant[] = [
  "full-window-full-parse",
  "full-window-header-parse",
  "covering-header-parse",
  "covering-full-parse",
];

async function runVariant(
  v: Variant,
  s: Scenario,
  keysByAgent: Map<string, string[]>,
  ctx: AccountContext,
) {
  // The deployed region list, as the real loader reads it off the agent Lambda's REGIONS env
  // (a comma-joined string parsed by deployedRegions), not as a bare array literal.
  const covering = v === "covering-header-parse" || v === "covering-full-parse";
  const want = covering ? deployedRegions(REGION_POOL.slice(0, s.regions).join(",")) : [];
  await Promise.all(
    [...keysByAgent.values()].map((keys) => {
      if (v === "full-window-full-parse") return fetchRuns(keys, ctx);
      if (v === "full-window-header-parse") return fetchRunHeaders(keys, ctx);
      // covering-full-parse is what loadAgentsFull does, and therefore what the Overview costs
      // AFTER the tier move: the same early-stopping fetch, parsing whole AgentRun bodies. Its
      // pair is covering-header-parse, the Overview's cost before the move. The two read the same
      // keys, so any difference between them is the parse, which is the thing being decided.
      const fetchBatch = v === "covering-full-parse" ? fetchRuns : fetchRunHeaders;
      return fetchCovering(keys, want, (batch) => fetchBatch(batch, ctx));
    }),
  );
}

/**
 * Drive N agent loads CONCURRENTLY, not serially. A per-unit cost measured in isolation is
 * not that cost inside a saturated parallel run, and the error runs optimistic: on #193 an
 * isolated 382ms measurement was 1.9s under 10 workers, a 4x miss, twice.
 */
async function measure(s: Scenario, v: Variant) {
  const { objects, keysByAgent } = buildCorpus(s);
  const counters = { gets: 0 };
  const { server, port } = await startStub(objects, counters);
  const ctx = ctxFor(port);

  const cpu0 = process.cpuUsage();
  const t0 = process.hrtime.bigint();
  await runVariant(v, s, keysByAgent, ctx);
  const wallMs = Number(process.hrtime.bigint() - t0) / 1e6;
  const cpu = process.cpuUsage(cpu0);
  server.close();

  return {
    scenario: s.name,
    variant: v,
    agents: s.agents,
    regions: s.regions,
    fetches: counters.gets,
    wallMs: Math.round(wallMs),
    cpuMs: Math.round((cpu.user + cpu.system) / 1000),
  };
}

async function main() {
  const rows = [];
  for (const s of SCENARIOS) {
    for (const v of VARIANTS) {
      await measure(s, v); // warm
      rows.push(await measure(s, v));
    }
  }
  console.table(rows);
}

if (process.argv[1] && process.argv[1].endsWith("bench-read-path.ts")) {
  void main();
}
