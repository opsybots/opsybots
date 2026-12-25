// SPDX-License-Identifier: Apache-2.0
/**
 * HOW MANY CONNECTED ACCOUNTS ONE INSTALL'S JOBS PASS HANDLES. Run as `pnpm bench:jobs` (vitest.scale.config.ts); the default suite
 * never picks it up.
 *
 * A measurement, not a model. The real job functions run against PGlite through the real accounts
 * repo, so their own sequencing and concurrency decide the wall time: runSweep's row loop,
 * listForSweep's decrypt waves, readAccountVersions' fan-out, prewarmReports' sequential loop
 * through ensureReportWithOutcome and the real view sources, and deliverReports' account loop.
 * Only AWS is stubbed, by a sleep of the modeled cost divided by TIME_SCALE, and each stage's
 * measured wall time is multiplied back up. Real work (PGlite queries, Zod parses, composing the
 * report) is multiplied too, so every projection errs long, never short.
 *
 * The prewarm stops starting briefs PREWARM_STOP_MS into the pass, so one pass no longer generates
 * every brief a new week needs. Each fleet size therefore runs the first pass of a week in full,
 * then keeps running passes (a sweep and a prewarm, on the modeled clock) until every account has
 * its brief, and records how long that took.
 */
import { afterAll, describe, expect, it } from "vitest";
import { sql } from "drizzle-orm";
import { makeTestDb, stubCrypto } from "@/lib/tenancy/test/db";
import {
  makeAccountsRepo,
  PREWARM_ROW_LIMIT,
  SWEEP_ROW_LIMIT,
  type AccountsRepo,
  type SweepRow,
} from "@/lib/tenancy/accounts-repo";
import { tenants } from "@/lib/tenancy/schema";
import type { SecretCrypto } from "@/lib/tenancy/crypto";
import type { TenancyDb } from "@/lib/tenancy/db";
import { INSTALL_TENANT_ID } from "@/lib/install/constants";
import { SYSTEM_SCOPE } from "@/lib/auth/viewer-scope";
import { GENERATED_DEFAULT_ARTIFACT_VERSION, ONBOARDING_AGENTS_DATA } from "@/lib/agents.generated";
import { runSweep, type SweepDeps } from "@/lib/onboarding/sweep";
import { readAccountVersions } from "@/lib/updates/account-versions";
import { prewarmReports, type PrewarmDeps } from "@/lib/brief-prewarm";
import { ensureReportWithOutcome, type EnsureDeps, type EnsureOutcome } from "@/lib/brief-ensure";
import type { ReportModel } from "@/lib/brief-compose";
import { viewSourcesFor } from "@/lib/view-sources";
import { deliverReports, type DeliverDeps } from "@/lib/reports/deliver";
import { clientsFor, type AccountContext } from "@/lib/aws/client";
import type { FindingsSource } from "@/lib/aws/source";
import type { RunKeyMeta } from "@/lib/aws/s3";
import type { LambdaState } from "@/lib/aws/lambda";
import type { AgentRun } from "@/lib/schema/findings";
import { EMPTY_SUPPRESSION_FILE } from "@/lib/schema/suppressions";
import { buildCorpus, SCENARIOS } from "@/scripts/bench-read-path";
import { JOBS_PASS_DEADLINE_MS, JOBS_WATCHDOG_MS, PREWARM_STOP_MS } from "./limits";

/** A stub sleeps modeled ms / TIME_SCALE; projected ms = measured ms * TIME_SCALE. */
export const TIME_SCALE = 100;
/** One AWS API call (STS, S3, Lambda GetFunction, EventBridge). */
export const AWS_CALL_MS = 100;
/** One KMS Decrypt of a connected account's ExternalId. */
export const KMS_DECRYPT_MS = 30;
/** One weekly brief generation. Replace with a production median if the jobs logs ever carry
 *  one; today no ops event records how long a generation took. */
export const BEDROCK_BRIEF_MS = 30_000;
export const FLEET_SIZES = [10, 25, 50, 100, 200, 400];

/** EventBridge fires the jobs function every 10 minutes (JobsSchedule in the dashboard template). */
const PASS_CADENCE_MS = 10 * 60_000;
/** A stop on catching up, so a pass that makes no progress fails the size instead of hanging. */
const MAX_PASSES = 200;

/** The three bounds N is decided against: the report chain always starts, no pass of a new week is
 *  killed by the watchdog, and every account's weekly brief (and so its email) is generated within
 *  CATCHUP_BOUND_MS of the week starting. */
const SWEEP_UPDATE_CHECK_BOUND_MS = 0.75 * JOBS_PASS_DEADLINE_MS;
const TOTAL_BOUND_MS = 0.75 * JOBS_WATCHDOG_MS;
const CATCHUP_BOUND_MS = 6 * 60 * 60_000;

const AGENT_IDS = ONBOARDING_AGENTS_DATA.map((agent) => agent.id);

/**
 * Sleep for `modeledMs / TIME_SCALE` of real time. setTimeout alone would round a 0.3 ms decrypt up
 * to 1 ms and fire late on the 1 ms AWS calls, inflating every projection, so it covers only the
 * bulk of a long sleep and the last stretch polls the monotonic clock, yielding on each check so
 * concurrent stubs still overlap.
 */
async function sleepModeled(modeledMs: number): Promise<void> {
  const until = performance.now() + modeledMs / TIME_SCALE;
  const coarse = until - performance.now() - 1;
  if (coarse > 0) await new Promise((resolve) => setTimeout(resolve, coarse));
  while (performance.now() < until) await new Promise((resolve) => setImmediate(resolve));
}

/** The monotonic clock in modeled milliseconds, for a bound the code under test checks itself
 *  (the prewarm's stop): a real-time stop would never bind at 1/TIME_SCALE. */
function modeledNow(): number {
  return performance.now() * TIME_SCALE;
}

/** Run `fn` and project its wall time back to modeled milliseconds. */
async function projected<T>(fn: () => Promise<T>): Promise<{ value: T; ms: number }> {
  const t0 = performance.now();
  const value = await fn();
  return { value, ms: Math.round((performance.now() - t0) * TIME_SCALE) };
}

/** stubCrypto, with every decrypt paying KMS_DECRYPT_MS. Encrypt runs only while seeding. */
const kmsLikeCrypto: SecretCrypto = {
  encrypt: stubCrypto.encrypt,
  async decrypt(cipher) {
    await sleepModeled(KMS_DECRYPT_MS);
    return stubCrypto.decrypt(cipher);
  },
};

/**
 * The one-region read-path corpus, its synthetic agent ids mapped onto the real nine so the brief
 * composes against real agent definitions. Built once and served to every account.
 */
const corpus = (() => {
  const scenario = SCENARIOS.find((s) => s.regions === 1)!;
  const { objects, keysByAgent } = buildCorpus(scenario);
  const realIdByKey = new Map<string, string>();
  const keyMetas = new Map<string, RunKeyMeta[]>();
  [...keysByAgent.values()].forEach((keys, i) => {
    const agentId = AGENT_IDS[i]!;
    const metas = keys.map((key): RunKeyMeta => {
      realIdByKey.set(key, agentId);
      const m = /year=(\d+)\/month=(\d+)\/day=(\d+)\/run_id=([^.]+)\.json$/.exec(key)!;
      return {
        agent_id: agentId,
        account_id: "111111111111",
        run_id: m[4]!,
        key,
        year: m[1]!,
        month: m[2]!,
        day: m[3]!,
        size: objects.get(key)!.length,
        last_modified: undefined,
      };
    });
    // Newest first, as the real listing returns them.
    keyMetas.set(agentId, metas.reverse());
  });
  const run = (key: string): AgentRun => ({
    ...(JSON.parse(objects.get(key)!.body) as AgentRun),
    agent_id: realIdByKey.get(key)!,
  });
  return { keyMetas, run };
})();

/** A FindingsSource over the corpus in which every method costs one AWS call. A context carrying
 *  a source is never cached (lib/aws/s3-cache.ts), so every account pays its reads in full. */
function corpusSource(): FindingsSource {
  async function call<T>(value: () => T): Promise<T> {
    await sleepModeled(AWS_CALL_MS);
    return value();
  }
  return {
    listAgentIds: () => call(() => [...AGENT_IDS]),
    listRunKeys: (agentId, limit) => call(() => (corpus.keyMetas.get(agentId) ?? []).slice(0, limit)),
    fetchRun: (key) => call(() => corpus.run(key)),
    fetchRuns: (keys) => call(() => keys.map(corpus.run)),
    readSuppressions: () => call(() => EMPTY_SUPPRESSION_FILE),
    // REGIONS set to the corpus's one region, so the covering read stops after one document.
    describeAgentLambda: (agentId) =>
      call((): LambdaState => ({ exists: true, function_name: `opsybots-${agentId}`, regions: "us-east-1" })),
    listAgentSchedules: () => call(() => []),
    callerIdentity: () => call(() => ({ account_id: "111111111111", arn: undefined, user_id: undefined })),
  };
}

const narrative = {
  executiveVerdict: "Steady.",
  executiveParagraphs: ["Nothing urgent this week."],
  complianceClause: null,
  technicalParagraphs: ["No change worth acting on."],
  priorities: [],
  pillarNotes: {},
};

/** Never invoked: every read goes through the context's source. Built once, not per account. */
const clients = clientsFor({ region: "us-east-1" });

async function seedFleet(n: number): Promise<{ db: TenancyDb; repo: AccountsRepo }> {
  const db = await makeTestDb();
  const repo = makeAccountsRepo({ db, crypto: kmsLikeCrypto });
  await db.insert(tenants).values({ id: INSTALL_TENANT_ID, name: "Scale" });
  for (let i = 0; i < n; i++) {
    const accountId = String(100_000_000_000 + i);
    await repo.create(INSTALL_TENANT_ID, {
      accountId,
      label: `Account ${i}`,
      roleArn: `arn:aws:iam::${accountId}:role/opsybots-dashboard-reader`,
      externalId: `external-${i}`,
      region: "us-east-1",
      resourcePrefix: "opsybots",
    });
  }
  return { db, repo };
}

interface Row {
  accounts: number;
  sweep_ms: number;
  update_check_read_ms: number;
  prewarm_ms: number;
  delivery_ms: number;
  sweep_plus_update_check_ms: number;
  total_ms: number;
  /** Briefs the first pass of the week generated before the prewarm's stop. */
  first_pass_briefs: number;
  /** Passes until every account had this week's brief, the first pass included. */
  passes: number;
  /** Passes that generated no brief, because cache hits filled the prewarm up to its stop. */
  idle_passes: number;
  /** The longest pass of the week, every pass until the last brief included. */
  worst_total_ms: number;
  /** From the week's first pass starting to the last account's brief being saved. */
  catchup_ms: number;
}

const rows: Row[] = [];

describe("jobs pass at scale", () => {
  afterAll(() => {
    console.table(rows);
    const n = rows
      .filter(
        (r) =>
          r.sweep_plus_update_check_ms <= SWEEP_UPDATE_CHECK_BOUND_MS &&
          r.worst_total_ms <= TOTAL_BOUND_MS &&
          r.catchup_ms <= CATCHUP_BOUND_MS,
      )
      .at(-1)?.accounts;
    console.log(
      `N = ${n ?? "none"} (largest fleet with sweep + update check read <= ${SWEEP_UPDATE_CHECK_BOUND_MS} ms, ` +
        `every pass <= ${TOTAL_BOUND_MS} ms and every brief within ${CATCHUP_BOUND_MS} ms)`,
    );
  });

  for (const n of FLEET_SIZES) {
    it(`${n} accounts`, async () => {
      const { db, repo } = await seedFleet(n);
      // The live prewarm's stop is measured from the start of the pass (lib/jobs/pass-live.ts).
      const passStart = modeledNow();

      // (a) The sweep, its real queue claim and stamps, a probe of two AWS calls (STS, S3).
      let probes = 0;
      const sweepDeps: SweepDeps = {
        list: () => repo.listForSweep(SWEEP_ROW_LIMIT),
        probe: async () => {
          probes++;
          await sleepModeled(2 * AWS_CALL_MS);
          return "active";
        },
        activate: (t, a) => repo.activate(t, a),
        disable: (t, a) => repo.disable(t, a),
        remove: (t, a) => repo.remove(t, a),
        markSwept: (ids) => repo.markSwept(ids),
      };
      const sweep = await projected(() => runSweep(sweepDeps));
      const { rows: stamped } = await db.execute<{ n: number }>(
        sql`select count(*)::int as n from connected_accounts where last_swept_at is not null`,
      );
      expect(sweep.value.deadlineHit).toBe(false);
      expect(probes).toBe(Math.min(n, SWEEP_ROW_LIMIT));
      expect(stamped[0]!.n).toBe(Math.min(n, SWEEP_ROW_LIMIT));

      // (b) The update check's account read, as liveUpdateCheckJobDeps().readAccounts does it: the install's
      // active accounts, then one GetFunction per agent per account.
      let describes = 0;
      const updateCheck = await projected(async () => {
        const accounts = await repo.listForTenant(INSTALL_TENANT_ID, SYSTEM_SCOPE);
        return readAccountVersions(
          accounts,
          AGENT_IDS,
          async (_account, agentId): Promise<LambdaState> => {
            describes++;
            await sleepModeled(AWS_CALL_MS);
            return {
              exists: true,
              function_name: `opsybots-${agentId}`,
              artifact_version: GENERATED_DEFAULT_ARTIFACT_VERSION,
            };
          },
          new Date(),
        );
      });
      expect(AGENT_IDS).toHaveLength(9);
      expect(describes).toBe(AGENT_IDS.length * n);
      expect(updateCheck.value.map((v) => v.lowest)).toEqual(Array(n).fill(GENERATED_DEFAULT_ARTIFACT_VERSION));

      // (c) The report prewarm on the first pass of a week: an empty archive, so every account
      // claimed needs a brief, until the prewarm's stop. The archive is S3, so its reads and
      // writes cost an AWS call each.
      let generates = 0;
      const archived = new Map<string, ReportModel>();
      const ensureDeps: EnsureDeps = {
        generate: async () => {
          generates++;
          await sleepModeled(BEDROCK_BRIEF_MS);
          return { narrative, modelId: "us.anthropic.claude-sonnet-4-6" };
        },
        archive: {
          getReport: async (week, ctx) => {
            await sleepModeled(AWS_CALL_MS);
            return archived.get(`${ctx.accountId}:${week}`) ?? null;
          },
          putReport: async (week, report, ctx) => {
            await sleepModeled(AWS_CALL_MS);
            archived.set(`${ctx.accountId}:${week}`, report);
          },
        },
      };
      const outcomes: EnsureOutcome[] = [];
      const prewarmDeps: PrewarmDeps = {
        list: () => repo.listForSweep(PREWARM_ROW_LIMIT),
        ensureFor: async (row: SweepRow) => {
          const ctx: AccountContext = {
            accountId: row.accountId,
            label: row.accountId,
            region: row.region,
            resourcePrefix: row.resourcePrefix,
            bucket: row.bucket ?? `${row.resourcePrefix}-agent-findings`,
            clients,
            source: corpusSource(),
          };
          const result = await ensureReportWithOutcome(row.tenantId, ctx, viewSourcesFor(ctx), new Date(), ensureDeps);
          outcomes.push(result.outcome);
        },
      };
      const prewarm = await projected(() =>
        prewarmReports(prewarmDeps, { stopAt: passStart + PREWARM_STOP_MS, now: modeledNow }),
      );
      expect(generates).toBe(prewarm.value.warmed);
      expect(prewarm.value.warmed + prewarm.value.deferred).toBe(Math.min(n, PREWARM_ROW_LIMIT));
      expect(new Set(outcomes)).toEqual(new Set(["regenerated"]));
      const firstPassBriefs = generates;

      // (d) Email delivery over the real unbounded account list. Each account's snapshot read is
      // liveGetWeekSnapshot's shape: the account row (one decrypt), then one S3 read. Every account
      // is already delivered, so the loop reaches the ledger and stops there.
      const snapshot = archived.values().next().value!;
      let snapshotReads = 0;
      let ledgerReads = 0;
      const deliverDeps: DeliverDeps = {
        now: new Date(),
        appBaseUrl: "https://dashboard.example.test",
        emailConfigured: () => true,
        listAccounts: async () =>
          (await repo.listForSweep())
            .filter((r) => r.status === "active")
            .map((r) => ({ tenantId: r.tenantId, accountId: r.accountId, label: r.label })),
        getWeekSnapshot: async (tenantId, accountId) => {
          snapshotReads++;
          await repo.getSweepRow(tenantId, accountId);
          await sleepModeled(AWS_CALL_MS);
          return snapshot;
        },
        hasDelivered: async () => {
          ledgerReads++;
          return true;
        },
        listRecipients: async () => [],
        send: async () => {},
        recordDelivery: async () => {},
      };
      const delivery = await projected(() => deliverReports(deliverDeps));
      expect(snapshotReads).toBe(n);
      expect(ledgerReads).toBe(n);
      expect(delivery.value).toEqual({ sent: 0, skipped: n });

      // The rest of the week's first hours: one pass every PASS_CADENCE_MS, each a sweep (whose
      // stamps rotate the queue the prewarm lists from) and a prewarm up to its stop, until every
      // account has this week's brief. A brief saved by an earlier pass is a cache hit, so each
      // pass carries on where the last stopped. The update check read and delivery cost the same every
      // pass at one fleet size, so both are charged from the first pass rather than run again;
      // the update check read sits between the sweep and the prewarm, as live.
      //
      // A pass can generate nothing: past PREWARM_ROW_LIMIT accounts the prewarm lists only the
      // stalest 200, and when the accounts still without a brief sit behind enough cache hits to
      // fill the time to the stop, it reaches none of them. That is not a stall. The sweep stamps
      // the front of the same queue every pass, so every account reaches the front of the
      // prewarm's list within one turn of the queue; more idle passes in a row than that is one.
      const turnOfTheQueue = Math.ceil(n / SWEEP_ROW_LIMIT) + 1;
      let passes = 1;
      let idlePasses = 0;
      let idleRun = 0;
      let worstTotal = sweep.ms + updateCheck.ms + prewarm.ms + delivery.ms;
      let catchup = sweep.ms + updateCheck.ms + prewarm.ms;
      while (archived.size < n) {
        passes++;
        expect(passes, "a new week did not reach every account").toBeLessThanOrEqual(MAX_PASSES);
        const start = modeledNow();
        const sweepAgain = await projected(() => runSweep(sweepDeps));
        const before = archived.size;
        const prewarmAgain = await projected(() =>
          prewarmReports(prewarmDeps, {
            stopAt: start - updateCheck.ms + PREWARM_STOP_MS,
            now: modeledNow,
          }),
        );
        if (archived.size === before) {
          idlePasses++;
          idleRun++;
          expect(idleRun, `no brief for ${idleRun} passes in a row`).toBeLessThanOrEqual(turnOfTheQueue);
        } else {
          idleRun = 0;
        }
        worstTotal = Math.max(worstTotal, sweepAgain.ms + updateCheck.ms + prewarmAgain.ms + delivery.ms);
        catchup = (passes - 1) * PASS_CADENCE_MS + sweepAgain.ms + updateCheck.ms + prewarmAgain.ms;
      }
      expect(generates).toBe(n);

      rows.push({
        accounts: n,
        sweep_ms: sweep.ms,
        update_check_read_ms: updateCheck.ms,
        prewarm_ms: prewarm.ms,
        delivery_ms: delivery.ms,
        sweep_plus_update_check_ms: sweep.ms + updateCheck.ms,
        total_ms: sweep.ms + updateCheck.ms + prewarm.ms + delivery.ms,
        first_pass_briefs: firstPassBriefs,
        passes,
        idle_passes: idlePasses,
        worst_total_ms: worstTotal,
        catchup_ms: catchup,
      });
    });
  }
});
