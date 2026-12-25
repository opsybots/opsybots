// SPDX-License-Identifier: Apache-2.0
import { z } from "zod";

export const BriefPriority = z.object({
  title: z.string(),
  rationale: z.string(),
  findingIds: z.array(z.string()).min(1),
});

// The caps are trimmed, not rejected: a model that emits a few extra paragraphs or
// priorities (common on content-heavy accounts) must not fail validation and degrade the
// whole brief to the mechanical fallback. The prompt asks for these counts; this is the backstop.
export const BriefNarrative = z.object({
  executiveVerdict: z.string(),
  executiveParagraphs: z
    .array(z.string())
    .min(1)
    .transform((a) => a.slice(0, 5)),
  complianceClause: z.string().nullable().default(null),
  technicalParagraphs: z
    .array(z.string())
    .min(1)
    .transform((a) => a.slice(0, 5)),
  priorities: z.array(BriefPriority).transform((a) => a.slice(0, 6)),
  pillarNotes: z.record(z.string(), z.string()).default({}),
});
export type BriefNarrative = z.infer<typeof BriefNarrative>;
