// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { resolve } from "node:path";
import { readFileSync } from "node:fs";
import { AUDIT_COVERAGE, ROUTE_RECORDED } from "./coverage";
import { ALL_AUDIT_ACTIONS, AUDIT_ACTIONS } from "./actions";
import {
  DASHBOARD_ROOT,
  exportedActions,
  isServerActionFile,
  toDashboardRelative,
  walk,
} from "@/test/source-scan";

/** Where the discovery walk looks. See coverage.ts's SCOPE docblock for why this is broad (all of
 *  app/ and lib/) rather than narrowed to this feature's original app/(app) + app/(auth) footprint. */
const SCAN_ROOTS = ["app", "lib"];

// The walk, the "use server" directive check and the export extractor live in
// test/source-scan.ts, shared with the basePath drift gate (lib/base-path-drift.test.ts), so
// both gates find the same files and read the same exports. Their doc comments moved with them.
function discoverActionFiles(): string[] {
  const all: string[] = [];
  for (const root of SCAN_ROOTS) walk(resolve(DASHBOARD_ROOT, root), all);
  return all.filter(isServerActionFile).map(toDashboardRelative).sort();
}

describe("audit coverage", () => {
  it("AUDIT_COVERAGE lists exactly the in-scope \"use server\" action files", () => {
    const discovered = discoverActionFiles();
    const declared = Object.keys(AUDIT_COVERAGE).sort();

    const missing = discovered.filter((f) => !declared.includes(f));
    const stale = declared.filter((f) => !discovered.includes(f));

    expect(
      missing,
      `New "use server" action file(s) with no AUDIT_COVERAGE entry: ${missing.join(", ")}. This ` +
        `is a brand-new action FILE, invisible to the per-file test below because nothing ` +
        `enumerated it before now. Add an entry classifying every export in it, or null plus a ` +
        `reason for each one that deliberately records nothing.`,
    ).toEqual([]);
    expect(
      stale,
      `AUDIT_COVERAGE lists file(s) that are no longer "use server" action files in scope: ` +
        `${stale.join(", ")}. Remove the entry (the file was deleted, renamed, or lost its directive).`,
    ).toEqual([]);
  });

  it.each(Object.keys(AUDIT_COVERAGE))("%s has every export classified", (rel) => {
    const declared = AUDIT_COVERAGE[rel]!;
    const actual = exportedActions(rel);

    for (const name of actual) {
      expect(
        Object.hasOwn(declared, name),
        `${rel}: "${name}" is not in AUDIT_COVERAGE. Add it with its audit event, or null plus a ` +
          `reason if it deliberately records nothing.`,
      ).toBe(true);
    }

    for (const name of Object.keys(declared)) {
      expect(actual, `${rel}: AUDIT_COVERAGE lists "${name}", which no longer exists.`).toContain(name);
    }
  });

  it("only names events that exist in the catalog", () => {
    for (const [rel, actions] of Object.entries(AUDIT_COVERAGE)) {
      for (const [name, action] of Object.entries(actions)) {
        if (action === null) continue;
        // An action can record more than one distinct event from a single call (e.g.
        // completeNewPasswordAction, setAgentPaused); every one of them must be a real catalog
        // entry, not just the first.
        const events = Array.isArray(action) ? action : [action];
        expect(events.length, `${rel}:${name} lists an empty event array`).toBeGreaterThan(0);
        for (const event of events) {
          expect(ALL_AUDIT_ACTIONS, `${rel}:${name} names an unknown event "${event}"`).toContain(event);
        }
      }
    }
  });

  it("every catalog event is recorded by at least one covered action", () => {
    const used = new Set<string>();
    for (const actions of Object.values(AUDIT_COVERAGE)) {
      for (const action of Object.values(actions)) {
        if (action === null) continue;
        const events = Array.isArray(action) ? action : [action];
        for (const event of events) used.add(event);
      }
    }
    for (const action of Object.values(ROUTE_RECORDED)) used.add(action);
    for (const event of ALL_AUDIT_ACTIONS) {
      expect(
        [...used],
        `"${event}" is in AUDIT_ACTIONS but no action in AUDIT_COVERAGE names it. Either an action ` +
          `needs to record it (and this manifest needs updating to say so), or the catalog entry is ` +
          `dead and should be reconsidered.`,
      ).toContain(event);
    }
  });

  it.each(Object.entries(ROUTE_RECORDED))("%s names the event it records", (rel, action) => {
    let source = "";
    try {
      source = readFileSync(resolve(DASHBOARD_ROOT, rel), "utf8");
    } catch {
      /* reported below */
    }
    expect(source, `${rel} is listed in ROUTE_RECORDED but cannot be read.`).not.toBe("");
    const name = Object.entries(AUDIT_ACTIONS).find(([, v]) => v === action)![0];
    expect(source, `${rel} does not contain AUDIT_ACTIONS.${name}.`).toContain(`AUDIT_ACTIONS.${name}`);
  });
});
