// SPDX-License-Identifier: Apache-2.0
import { z } from "zod";
import { listOf } from "./lists";

// Mirrors shared/opsybots_agents/src/opsybots_agents/suppressions.py.
// If the pydantic schema changes upstream, update this file to match.

export const SuppressionMode = z.enum(["ack", "drop"]);
export type SuppressionMode = z.infer<typeof SuppressionMode>;

const isoDate = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}$/, "expected YYYY-MM-DD");

export const Suppression = z.object({
  finding_id: z.string().min(1),
  mode: SuppressionMode.default("ack"),
  resource_ids: listOf(z.string().min(1), 10_000).nullable().optional(),
  reason: z.string().min(1),
  added_by: z.string().min(1),
  added_at: isoDate,
  expires_at: isoDate.nullable().optional(),
});
export type Suppression = z.infer<typeof Suppression>;

export const SuppressionFile = z.object({
  version: z.number().int().default(1),
  updated_at: z.string().nullable().optional(),
  suppressions: listOf(Suppression, 10_000).default([]),
});
export type SuppressionFile = z.infer<typeof SuppressionFile>;

export const EMPTY_SUPPRESSION_FILE: SuppressionFile = {
  version: 1,
  updated_at: null,
  suppressions: [],
};
