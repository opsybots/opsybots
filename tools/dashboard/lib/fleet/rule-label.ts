// SPDX-License-Identifier: Apache-2.0
import type { AgentRuleView } from "./health";

/**
 * What distinguishes each of an agent's schedule rules from its siblings, or null when there is
 * nothing to distinguish.
 *
 * An agent deployed to several regions gets one EventBridge rule per region, all carrying the same
 * cron (`<prefix>-<agent>-us-east-1`, `-us-east-2`, `-sa-east-1`). The schedule cell rendered only
 * the humanized cadence, so those became three identical "weekly (Mon)" lines, and in edit mode
 * three indistinguishable dropdowns with no way to tell which region you were retuning.
 *
 * This returns the trailing part of each rule name past the prefix they all share, which for an
 * agent in several regions is exactly the region. It deliberately does NOT parse a region: the naming convention
 * is not uniform (account-global agents name their single rule `<prefix>-<agent>-weekly`), and the
 * rule Description that does carry the region is free prose. Taking the shared prefix off is true
 * whatever the suffix turns out to mean, which keeps the label honest if the convention changes.
 */
export function ruleDiscriminators(rules: readonly AgentRuleView[]): (string | null)[] {
  // One rule needs no discriminator: the cadence alone already identifies it, and appending
  // "weekly" to an account-global agent's only line would be noise.
  if (rules.length <= 1) return rules.map(() => null);

  const names = rules.map((r) => r.name);
  const shared = commonPrefixLength(names);
  return names.map((n) => {
    const suffix = n.slice(shared).replace(/^[-_]+/, "");
    // A rule whose name IS the shared prefix, or that shares nothing with its siblings, falls back
    // to the whole name: still distinguishing, never blank.
    return suffix === "" ? n : suffix;
  });
}

function commonPrefixLength(names: string[]): number {
  const first = names[0] ?? "";
  let i = 0;
  while (i < first.length && names.every((n) => n[i] === first[i])) i++;
  return i;
}
