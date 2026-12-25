// SPDX-License-Identifier: Apache-2.0
import "server-only";
import type { AgentRun } from "@/lib/schema/findings";
import { EMPTY_SUPPRESSION_FILE, type SuppressionFile } from "@/lib/schema/suppressions";
import type { RunKeyMeta } from "./s3";
import type { LambdaState } from "./lambda";
import type { ScheduleRule } from "./eventbridge";
import type { CallerIdentity } from "./sts";

/**
 * Read-side data provider. The default (real) path reads S3/Lambda/EventBridge/STS;
 * a context may instead carry a `source` (today only the empty one below) that the
 * data-access functions delegate to. Defined in the aws layer so it never imports
 * request-context code: the source is attached to the context by the request-context
 * (dependency inversion).
 */
export interface FindingsSource {
  listAgentIds(): Promise<string[]>;
  listRunKeys(agentId: string, limit: number): Promise<RunKeyMeta[]>;
  fetchRun(key: string): Promise<AgentRun>;
  fetchRuns(keys: string[]): Promise<AgentRun[]>;
  readSuppressions(agentId: string): Promise<SuppressionFile>;
  describeAgentLambda(agentId: string): Promise<LambdaState>;
  listAgentSchedules(agentId: string): Promise<ScheduleRule[]>;
  callerIdentity(): Promise<CallerIdentity>;
}

/**
 * A FindingsSource that yields nothing — for a tenant with no connected accounts.
 * Attaching this to the context guarantees such a tenant NEVER falls through to the
 * dashboard's own findings bucket (cross-tenant exposure); the dashboard renders its
 * connect-account empty state instead.
 */
export function emptySource(): FindingsSource {
  return {
    async listAgentIds() {
      return [];
    },
    async listRunKeys() {
      return [];
    },
    async fetchRun(key) {
      throw new Error(`no run for ${key}: the source is empty`);
    },
    async fetchRuns() {
      return [];
    },
    async readSuppressions() {
      return EMPTY_SUPPRESSION_FILE;
    },
    async describeAgentLambda(agentId) {
      return { exists: false, function_name: agentId };
    },
    async listAgentSchedules() {
      return [];
    },
    async callerIdentity() {
      return { account_id: undefined, arn: undefined, user_id: undefined };
    },
  };
}
