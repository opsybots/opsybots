// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { STSClient, AssumeRoleCommand } from "@aws-sdk/client-sts";
import { S3Client, ListObjectsV2Command } from "@aws-sdk/client-s3";
import { BedrockRuntimeClient } from "@aws-sdk/client-bedrock-runtime";
import { config } from "@/lib/config";
import { invokeClaudeJson } from "@/lib/aws/bedrock";
import { briefModelId } from "@/lib/brief-narrative";
import { classifyBedrockError, type BedrockAccessCause } from "@/lib/aws/bedrock-access";
/**
 * The probe's own timeouts, TIGHTER than the shared AWS_REQUEST_TIMEOUT_MS used by the render
 * path, and with retries off (#183).
 *
 * Both calls are trivially small: an AssumeRole and a ListObjectsV2 with MaxKeys=1. Eight
 * seconds is a sane ceiling for a bulk read on a page a human is waiting for; here it is absurd,
 * and it is load-bearing that it is not, because the sweep's wall-clock budget can overshoot by
 * one row and that row's worst case is what has to fit inside PROBE_PHASE_CEILING_MS alongside
 * the other jobs in the same pass. See SWEEP_BUDGET_MS for the arithmetic.
 *
 * `maxAttempts: 1` (no retry) is deliberate and is what makes the bound exact rather than
 * approximate: the SDK's default of 3 attempts with exponential backoff would multiply the
 * worst case by more than three and make it unpredictable. Nothing is lost, because a
 * transient failure here already has a retry, a better one: probeConnection maps a
 * non-AccessDenied error to "unknown", runSweep leaves the row untouched, and the next pass ten
 * minutes later tries again with fresh credentials.
 */
export const PROBE_REQUEST_TIMEOUT_MS = 3_000;
export const PROBE_CONNECTION_TIMEOUT_MS = 2_000;
/** Worst case for ONE probe: two sequential calls, each one attempt. */
export const PROBE_WORST_CASE_MS = PROBE_REQUEST_TIMEOUT_MS * 2;

const PROBE_TIMEOUTS = {
  maxAttempts: 1,
  requestHandler: {
    requestTimeout: PROBE_REQUEST_TIMEOUT_MS,
    connectionTimeout: PROBE_CONNECTION_TIMEOUT_MS,
  },
};

export interface ProbeInput {
  roleArn: string;
  externalId: string;
  region: string;
  bucket: string;
}
/**
 * `wrong_region` means the role works but the findings bucket lives in a Region other than the
 * connection's own, so every list is refused with a redirect and the probe can never succeed.
 * It is NOT "scanning": waiting cannot fix it, and only the admin can (connect again where the
 * stack is). `ProbeResult` carries the Region S3 named so the copy can say so.
 */
export type ProbeState = "awaiting_stack" | "scanning" | "active" | "unknown" | "wrong_region";
export type ProbeResult =
  | { state: Exclude<ProbeState, "wrong_region"> }
  | { state: "wrong_region"; bucketRegion: string };
export interface TempCreds {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken: string;
}
export interface ProbeDeps {
  assumeRole(input: ProbeInput): Promise<TempCreds>;
  listFindings(creds: TempCreds, input: ProbeInput): Promise<boolean>;
}

/** Pure state machine over injected I/O — see liveProbeDeps for the real calls. */
export async function probeConnection(input: ProbeInput, deps: ProbeDeps): Promise<ProbeResult> {
  let creds: TempCreds;
  try {
    creds = await deps.assumeRole(input);
  } catch (err) {
    // Distinguish a definite authz/trust failure (role gone, ExternalId/trust revoked → AccessDenied)
    // from a transient STS error (throttling, timeout, 5xx). Only the former should disable an account.
    const name = (err as { name?: string } | null)?.name ?? "";
    return { state: name === "AccessDenied" || name === "AccessDeniedException" ? "awaiting_stack" : "unknown" };
  }
  try {
    return { state: (await deps.listFindings(creds, input)) ? "active" : "scanning" };
  } catch (err) {
    // Classified from the error the list already threw, so this costs no AWS call: the sweep's
    // probe-phase arithmetic (sweep-ceiling.test.ts) is unchanged.
    const bucketRegion = redirectedBucketRegion(err);
    if (bucketRegion !== null && bucketRegion !== input.region) {
      return { state: "wrong_region", bucketRegion };
    }
    return { state: "scanning" }; // role works; bucket not listable yet → still connecting
  }
}

/** A Region as AWS names one: `us-east-1`, `ap-southeast-2`, `us-gov-west-1`. */
const REGION_SHAPE = /^[a-z]{2}(-[a-z]+)+-[0-9]+$/;

/**
 * The Region S3 says the bucket lives in, when the error is S3 redirecting us there, else null.
 *
 * The predicate is the SDK's own (`regionRedirectMiddleware` in @aws-sdk/middleware-sdk-s3, the
 * code `followRegionRedirects` turns on): an `x-amz-bucket-region` header on a 301, or on a 400
 * IllegalLocationConstraintException. The header alone is not enough, because S3 sends it on
 * other answers too (a 403, for one). It is read off `$response`, which the SDK attaches to the
 * thrown error as a non-enumerable property. The value is interpolated into copy an admin acts
 * on, so anything not shaped like a Region is ignored.
 */
function redirectedBucketRegion(err: unknown): string | null {
  const e = err as {
    name?: string;
    $metadata?: { httpStatusCode?: number };
    $response?: { headers?: Record<string, string | undefined> };
  } | null;
  const status = e?.$metadata?.httpStatusCode;
  const redirected = status === 301 || (status === 400 && e?.name === "IllegalLocationConstraintException");
  const region = e?.$response?.headers?.["x-amz-bucket-region"];
  return redirected && typeof region === "string" && REGION_SHAPE.test(region) ? region : null;
}

/**
 * One STS client for every probe, not one per row (#183).
 *
 * The sweep calls assumeRole once per connected account, serially. A fresh client per call means
 * a fresh HTTPS connection to STS per account, so every row paid a TLS handshake (~2 extra round
 * trips) before its first useful byte. The client is credential-free and region-fixed, so there
 * is nothing per-row about it to keep. The S3 client below genuinely IS per-row: it is built
 * from that row's temporary credentials.
 */
let _sts: STSClient | null = null;
function stsClient(): STSClient {
  return (_sts ??= new STSClient({ region: config.region, ...PROBE_TIMEOUTS }));
}

export const liveProbeDeps: ProbeDeps = {
  async assumeRole(input) {
    const out = await stsClient().send(
      new AssumeRoleCommand({
        RoleArn: input.roleArn,
        RoleSessionName: "opsybots-onboard-check",
        ExternalId: input.externalId,
        DurationSeconds: 900,
      }),
    );
    const c = out.Credentials;
    if (!c?.AccessKeyId || !c.SecretAccessKey || !c.SessionToken) {
      throw new Error("AssumeRole returned no credentials");
    }
    return { accessKeyId: c.AccessKeyId, secretAccessKey: c.SecretAccessKey, sessionToken: c.SessionToken };
  },
  async listFindings(creds, input) {
    const s3 = new S3Client({ region: input.region, credentials: creds, ...PROBE_TIMEOUTS });
    const out = await s3.send(
      new ListObjectsV2Command({ Bucket: input.bucket, Prefix: "agent_id=", MaxKeys: 1 }),
    );
    return (out.KeyCount ?? 0) > 0;
  },
};

/**
 * A Bedrock access check, deliberately SEPARATE from probeConnection and never run by the sweep.
 *
 * The sweep's arithmetic is pinned by sweep-ceiling.test.ts:
 *   SWEEP_BUDGET_MS (15_000) + PROBE_WORST_CASE_MS (6_000) + SWEEP_HANDLER_RESERVE_MS (6_000)
 *   = 27_000 < PROBE_PHASE_CEILING_MS (30_000)
 * Three seconds of headroom. A third sequential probe call at PROBE_REQUEST_TIMEOUT_MS takes the
 * worst case to 9_000 and the total to exactly 30_000, which fails that test and would ship a
 * probe phase that starves the jobs running after it in the same pass. So this runs only where a human is already waiting: once at the end
 * of the connect wizard, and on an explicit recheck. Ongoing detection is passive instead, from
 * the provenance the agents already record. See lib/fleet/inference-health.ts.
 */
export interface BedrockProbeDeps {
  assumeRole(input: ProbeInput): Promise<TempCreds>;
  invoke(creds: TempCreds, input: ProbeInput): Promise<void>;
}

export async function probeBedrockAccess(
  input: ProbeInput,
  deps: BedrockProbeDeps,
): Promise<BedrockAccessCause> {
  let creds: TempCreds;
  try {
    creds = await deps.assumeRole(input);
  } catch {
    return "ok"; // not this probe's finding; probeConnection reports a broken connection
  }
  try {
    await deps.invoke(creds, input);
    return "ok";
  } catch (err) {
    return classifyBedrockError(err);
  }
}

export const liveBedrockProbeDeps: BedrockProbeDeps = {
  assumeRole: liveProbeDeps.assumeRole,
  async invoke(creds, input) {
    // The account's OWN region and geo-derived model id, resolved the same way the brief will
    // resolve it, so a pass here means the exact call the brief makes is permitted. A region
    // with no geo profile throws out of briefModelId rather than denying, and classifies as
    // "ok": refusing to serve a region is not the customer's Bedrock access being denied.
    const client = new BedrockRuntimeClient({
      region: input.region,
      credentials: creds,
      ...PROBE_TIMEOUTS,
    });
    // One output token: the probe is asking "may I", not "answer me".
    await invokeClaudeJson({
      modelId: briefModelId(undefined, input.region),
      system: "Reply with the single word ok.",
      user: "ok",
      maxTokens: 1,
      client,
    });
  },
};
