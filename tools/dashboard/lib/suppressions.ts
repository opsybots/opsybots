// SPDX-License-Identifier: Apache-2.0
// Pure list + status logic for the suppressions editor. No I/O.
// Operates on a working set of rows keyed by a stable client row key, so duplicate
// finding_ids stay unambiguous. Domain validation stays in lib/schema/suppressions.ts.

import type { Suppression, SuppressionFile } from "@/lib/schema/suppressions";

export interface Row extends Suppression {
  _key: string;
}

let keyCounter = 0;
/** Stable unique key for a working-set row (client list identity). */
export function newRowKey(): string {
  keyCounter += 1;
  return `row-${keyCounter}`;
}

/** Seed working-set rows from a file, one stable key per entry. */
export function toRows(file: SuppressionFile): Row[] {
  return file.suppressions.map((s) => ({ ...s, _key: newRowKey() }));
}

/** Strip row keys back into a file, preserving version/updated_at. */
export function rowsToFile(prev: SuppressionFile, rows: Row[]): SuppressionFile {
  return {
    version: prev.version,
    updated_at: prev.updated_at ?? null,
    suppressions: rows.map(({ _key, ...rest }) => {
      void _key;
      return rest;
    }),
  };
}

/** Replace the row with rowKey (edit), or append a new row with that key (add). No mutation. */
export function upsertSuppression(rows: Row[], entry: Suppression, rowKey: string): Row[] {
  if (rows.some((r) => r._key === rowKey)) {
    return rows.map((r) => (r._key === rowKey ? { ...entry, _key: rowKey } : r));
  }
  return [...rows, { ...entry, _key: rowKey }];
}

/** Drop the row with rowKey. No mutation. */
export function removeSuppression(rows: Row[], rowKey: string): Row[] {
  return rows.filter((r) => r._key !== rowKey);
}

/** Split the partial-scope textarea on newlines/commas; trim, drop empties, dedupe. */
export function parseResourceIds(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of text.split(/[\n,]/)) {
    const v = part.trim();
    if (v && !seen.has(v)) {
      seen.add(v);
      out.push(v);
    }
  }
  return out;
}

export interface StatusBadge {
  tone: "success" | "warning" | "danger" | "muted";
  label: string;
}

function daysBetween(fromIso: string, toIso: string): number | null {
  const from = new Date(`${fromIso}T00:00:00Z`).getTime();
  const to = new Date(`${toIso}T00:00:00Z`).getTime();
  if (Number.isNaN(from) || Number.isNaN(to)) return null;
  return Math.round((to - from) / 86_400_000);
}

/** Status badge for a suppression relative to `today` (YYYY-MM-DD). Pure — no clock read. */
export function suppressionStatus(s: Suppression, today: string): StatusBadge {
  if (!s.expires_at) return { tone: "muted", label: "never expires" };
  const days = daysBetween(today, s.expires_at);
  if (days === null) return { tone: "success", label: "active" };
  if (days < 0) return { tone: "danger", label: "expired" };
  if (days <= 14) return { tone: "warning", label: `expires in ${days}d` };
  return { tone: "success", label: "active" };
}

function sameScope(a: Suppression, b: Suppression): boolean {
  const aSet = new Set(a.resource_ids ?? []);
  const bSet = new Set(b.resource_ids ?? []);
  if (aSet.size === 0 && bSet.size === 0) return true; // both whole-finding
  if (aSet.size !== bSet.size) return false;
  return [...aSet].every((id) => bSet.has(id));
}

/** Active = no expiry, or expiry on/after `today` (both are YYYY-MM-DD). */
export function isActiveSuppression(s: Suppression, today: string): boolean {
  if (!s.expires_at) return true;
  return s.expires_at >= today;
}

/** True when an active list already contains an entry with the same finding_id and same scope. */
export function isDuplicateSuppression(existing: Suppression[], entry: Suppression): boolean {
  return existing.some((s) => s.finding_id === entry.finding_id && sameScope(s, entry));
}

/** Derive a human "added_by" from the STS caller identity (arn tail, then user_id, then ""). */
export function defaultAddedBy(id: { arn?: string | null; user_id?: string | null }): string {
  return id.arn?.split("/").pop() ?? id.user_id ?? "";
}
