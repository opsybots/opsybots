// SPDX-License-Identifier: Apache-2.0
import { z } from "zod";

/**
 * Lists in a stored file, read so that a bad file costs little to refuse.
 *
 * Zod describes every problem it finds. The files come from the connected accounts' own buckets, and a
 * small one holding a hundred thousand empty items took hundreds of megabytes to describe. So a list here
 * has a longest length, and its first bad item is the only one reported.
 */
export function listOf<T extends z.ZodType>(item: T, max: number) {
  return z
    .array(z.unknown())
    .max(max)
    .transform((items, ctx): z.output<T>[] => {
      const out: z.output<T>[] = [];
      for (const [i, value] of items.entries()) {
        const parsed = item.safeParse(value);
        if (!parsed.success) {
          const first = parsed.error.issues[0]!;
          ctx.addIssue({ code: "custom", message: first.message, path: [i, ...first.path] });
          return z.NEVER;
        }
        out.push(parsed.data);
      }
      return out;
    });
}

/** A list of text, checked in one go for the same reason. */
export const listOfText = (max: number) =>
  z.custom<string[]>(
    (v) => Array.isArray(v) && v.length <= max && v.every((s) => typeof s === "string"),
    `expected a list of at most ${max} texts`,
  );

/** Whole numbers by name, checked in one go for the same reason. */
export const countsByName = z.custom<Record<string, number>>(
  (v) => typeof v === "object" && v !== null && !Array.isArray(v) && Object.values(v).every((n) => Number.isInteger(n)),
  "expected whole numbers by name",
);
