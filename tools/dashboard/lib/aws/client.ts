// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { S3Client, type S3ClientConfig } from "@aws-sdk/client-s3";
import { LambdaClient } from "@aws-sdk/client-lambda";
import { EventBridgeClient } from "@aws-sdk/client-eventbridge";
import { STSClient } from "@aws-sdk/client-sts";
import { BedrockRuntimeClient } from "@aws-sdk/client-bedrock-runtime";
import { config } from "@/lib/config";

export interface AccountClients {
  s3: S3Client;
  lambda: LambdaClient;
  eventbridge: EventBridgeClient;
  sts: STSClient;
  /** The weekly brief's model call. Runs on THIS account's credentials AND in this account's own
   *  region, so for a connected account the inference happens in the customer's own account and
   *  geography, not the dashboard's own. */
  bedrock: BedrockRuntimeClient;
}

export interface AccountContext {
  /** null = ambient/default (the account the dashboard itself runs in). */
  accountId: string | null;
  label: string;
  region: string;
  resourcePrefix: string;
  bucket: string;
  clients: AccountClients;
  /** Optional read-side override (e.g. the empty source). When set, data-access
   *  functions delegate to it instead of calling AWS. Type-only import — no cycle. */
  source?: import("./source").FindingsSource;
  /**
   * Opaque token identifying WHICH IDENTITY reads WHICH bucket, for the process-scoped S3 read
   * cache (lib/aws/s3-cache.ts). Absent means "do not cache", which is why it is optional: a
   * context that has not thought about this gets the uncached path rather than a guessed key.
   *
   * The bucket alone is NOT a safe key. `connected_accounts` is unique on (tenant_id,
   * account_id), so two tenants may connect the SAME AWS account, each with its own ExternalId
   * and therefore its own assumed role, and they resolve to the same bucket name. Keying on the
   * bucket would let one tenant's cached read serve the other after its own trust was revoked.
   * contextForAccount therefore passes the same identity tuple it already keys its own memo on.
   */
  cacheScope?: string;
}

/**
 * Per-request AWS SDK timeouts (#183).
 *
 * The SDK's node handler defaults to NO request timeout, so a socket that opens and then goes
 * quiet hangs until the OS gives up. That is survivable on a page render, where a user
 * eventually reloads, and not survivable on the background sweep: a deadline is only a bound if
 * the calls it measures can actually be interrupted, and one wedged read would otherwise hang the
 * pass until the watchdog kills it, holding the sweep's job lease so later passes skip until it
 * expires.
 *
 * Sized well above any healthy call (a run-header GET is single-digit ms; the read-path
 * benchmark measures ~17.6ms per document under load) and well below the 60 s the web function and
 * the API Gateway integration allow a request (the test holds it under half of that, 30 s), so
 * this only ever fires on a genuinely dead connection. The SDK's own retry policy sits on top,
 * so a transient timeout is still retried rather than surfacing immediately.
 */
export const AWS_REQUEST_TIMEOUT_MS = 8_000;
export const AWS_CONNECTION_TIMEOUT_MS = 3_000;

/**
 * The Bedrock client gets its OWN timeout, and must not inherit the one above.
 *
 * AWS_REQUEST_TIMEOUT_MS is sized for a control-plane read (single-digit ms healthy, 8s is
 * "the socket is dead"). A brief narrative generates up to `max_tokens` 2000 and routinely takes
 * tens of seconds, so reusing that bound would abort every healthy call. Still finite, because an
 * un-timeboxed call in the background prewarm is exactly the shape that once wedged a background
 * job (#336).
 */
export const BEDROCK_REQUEST_TIMEOUT_MS = 120_000;

/**
 * The default Bedrock region, used ONLY when there is no connected account to inherit a region
 * from (the ambient path, and the pre-grant-upgrade fallback in narrativeDepsFor). It is a fixed
 * constant, not the dashboard's configured region.
 *
 * Every other Bedrock call now runs in the connected account's own region: `clientsFor` no
 * longer overrides Bedrock's region, and `briefModelId` (`lib/brief-narrative.ts`) derives the
 * geo-scoped inference profile id from that same region. This constant exists for the
 * dashboard's own Bedrock path, not as a product-wide pin.
 *
 * `ownBedrockRegion()` (lib/aws/bedrock.ts) answers with the install's own region, and reaches
 * this constant only when AWS_REGION is unset.
 */
export const BEDROCK_REGION = "us-east-1";

/** Build a set of AWS clients for one account. Omit `credentials` for the ambient chain. */
export function clientsFor(opts: {
  region: string;
  credentials?: S3ClientConfig["credentials"];
}): AccountClients {
  const timeouts = {
    requestHandler: {
      requestTimeout: AWS_REQUEST_TIMEOUT_MS,
      connectionTimeout: AWS_CONNECTION_TIMEOUT_MS,
    },
  };
  const base = opts.credentials
    ? { region: opts.region, credentials: opts.credentials, ...timeouts }
    : { region: opts.region, ...timeouts };
  return {
    s3: new S3Client(base),
    lambda: new LambdaClient(base),
    eventbridge: new EventBridgeClient(base),
    sts: new STSClient(base),
    bedrock: new BedrockRuntimeClient({
      ...base,
      requestHandler: {
        requestTimeout: BEDROCK_REQUEST_TIMEOUT_MS,
        connectionTimeout: AWS_CONNECTION_TIMEOUT_MS,
      },
    }),
  };
}

let _ambient: AccountContext | null = null;

/** Today's single-account behavior: ambient credentials + the global config prefix/bucket/region. */
export function ambientContext(): AccountContext {
  if (_ambient) return _ambient;
  _ambient = {
    accountId: null,
    label: "default",
    region: config.region,
    resourcePrefix: config.resourcePrefix,
    bucket: config.bucket,
    clients: clientsFor({ region: config.region }),
    // One fixed identity: the ambient chain reading the configured bucket. There is no
    // per-tenant dimension to confuse, since a tenant never falls back here (request-context.ts
    // serves an empty source instead, see its emptyContext comment).
    cacheScope: `ambient:${config.bucket}`,
  };
  return _ambient;
}
