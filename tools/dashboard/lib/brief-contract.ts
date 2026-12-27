// SPDX-License-Identifier: Apache-2.0
/**
 * Post-conditions on the weekly brief's model output, enforced in code rather than asserted in
 * the prompt. Pure: no I/O, no clock, no Bedrock, so every rule is testable against hand-built
 * adversarial input.
 *
 * Repair, never reject. A hard-rejecting rule once left briefs permanently degraded (see the
 * BriefNarrative cap comments), so a violation trims or substitutes and is reported. It never
 * throws and never sets `degraded`, which keeps its meaning of "no narrative at all".
 */
import type { BriefNarrative } from "@/lib/brief-schema";
import { pillarsWithCandidates, type BriefInput } from "@/lib/brief-input";
import { PILLARS } from "@/lib/pillars";
import { verdictForPosture } from "@/lib/brief-compose";
import { bareResourceId, containsToken } from "@/lib/resource-tokens";

export type ViolationRule =
  | "pillar-note-unknown-key"
  | "pillar-note-missing"
  | "pillar-note-without-findings"
  | "priority-unknown-finding-id"
  | "priority-all-finding-ids-unknown"
  | "resource-id-in-prose"
  | "em-dash-in-prose"
  | "number-in-prose"
  | "severity-word-in-prose";

export interface Violation {
  rule: ViolationRule;
  /** Dotted path of the offending field, e.g. "pillarNotes.cost" or "priorities[0]". */
  field: string;
  /** Non-sensitive context (a count, a matched keyword). Never prose, never a resource id. */
  detail?: string;
  /** Length of a matched resource identifier. Carried INSTEAD of `detail` for
   *  resource-id-in-prose: logging the text would put the identifier into the dashboard's CloudWatch,
   *  which is the thing the rule exists to prevent. */
  matchLength?: number;
}

export interface ContractResult {
  narrative: BriefNarrative;
  violations: Violation[];
  /** True when every executiveParagraphs entry named a resource identifier and the fallback
   *  sentence was substituted for all of them: no model executive prose survived. The caller
   *  (generateBriefNarrative) treats this as a failed generation, not a usable narrative, so it
   *  is never cached, delivered, or shown as if it were real prose. */
  executiveProseLost: boolean;
}

const PILLAR_IDS = new Set<string>(PILLARS.map((p) => p.id));

/** Keep only notes keyed by a real pillar id and carrying real text, on a pillar the model was shown
 *  a finding for: a note on any other can only be invented ("spend is within expected ranges"), and
 *  the report card writes its own line from the status and counts. Then run each surviving note
 *  through the same prose rules as every other model-authored field: a resource identifier drops
 *  the note (the later missing-note fallback covers it), everything else is repaired in place. */
function enforcePillarNotes(
  notes: BriefNarrative["pillarNotes"],
  input: BriefInput,
  tokens: string[],
  out: Violation[],
): BriefNarrative["pillarNotes"] {
  const kept: Record<string, string> = {};
  const withFindings = new Set<string>(pillarsWithCandidates(input));
  const droppedForResource = new Set<string>();
  for (const [key, note] of Object.entries(notes)) {
    if (!PILLAR_IDS.has(key)) {
      out.push({ rule: "pillar-note-unknown-key", field: `pillarNotes.${key}` });
      continue;
    }
    const trimmed = note.trim();
    if (!trimmed) continue;
    if (!withFindings.has(key)) {
      out.push({ rule: "pillar-note-without-findings", field: `pillarNotes.${key}` });
      continue;
    }
    const hit = firstToken(trimmed, tokens);
    if (hit) {
      out.push({ rule: "resource-id-in-prose", field: `pillarNotes.${key}`, matchLength: hit.length });
      droppedForResource.add(key);
      continue;
    }
    kept[key] = cleanProse(trimmed, `pillarNotes.${key}`, out);
  }
  for (const id of withFindings) {
    if (!kept[id] && !droppedForResource.has(id)) {
      out.push({ rule: "pillar-note-missing", field: `pillarNotes.${id}` });
    }
  }
  return kept;
}

/** Below this length a resource id is too generic to match safely (an id literally named "qa"
 *  would otherwise redact every paragraph that used the word). */
const MIN_TOKEN_LENGTH = 6;

/** Above this length alone, a token is treated as specific enough to be a real resource
 *  identifier even with no digit or separator: an ordinary English word this long is rare. */
const GENERIC_WORD_LENGTH = 12;

/** A digit or one of these separators is what makes a token look machine-generated rather than
 *  an ordinary English word: "orders-prod" and "web02east" versus "backups" and "production". */
const LOOKS_MACHINE_GENERATED = /[-_./]|\d/;

/** Mirrors the no-model sentences in composeSections, so a fully redacted section reads exactly
 *  like the mechanical fallback instead of inventing new copy. */
const FALLBACK_EXECUTIVE = "A detailed narrative is not available for this run.";
const FALLBACK_TECHNICAL = "Priorities ranked by severity.";

const SEVERITY_WORD = /\b(critical|high|medium|low)\b/i;
const NUMERIC = /\d|\$/;

/** A token is eligible to redact prose only if it clears MIN_TOKEN_LENGTH AND looks specific:
 *  it contains a digit or one of -, _, ., /, or is longer than GENERIC_WORD_LENGTH. Most real
 *  AWS resource ids qualify (a hyphenated suffix, an account-generated hash, a path); most
 *  ordinary English words do not. Without this guard, widening the match to bare ids would make
 *  a customer with a bucket literally named "backups" lose every sentence that used the word. */
function eligibleToken(token: string): boolean {
  return (
    token.length >= MIN_TOKEN_LENGTH &&
    (LOOKS_MACHINE_GENERATED.test(token) || token.length > GENERIC_WORD_LENGTH)
  );
}

/** Every resource identifier the model was actually shown, lowercased: both the "type:id" form
 *  built by brief-input and the bare id, since the model may echo either. */
function resourceTokens(input: BriefInput): string[] {
  const out = new Set<string>();
  for (const c of input.candidates) {
    for (const r of c.resources) {
      if (eligibleToken(r)) out.add(r.toLowerCase());
      const id = bareResourceId(r);
      if (eligibleToken(id)) out.add(id.toLowerCase());
    }
  }
  return [...out];
}

function firstToken(text: string, tokens: string[]): string | undefined {
  return tokens.find((t) => containsToken(text, t));
}

const EM_DASH = "\u2014";
const EM_DASH_RUN = /\s*\u2014\s*/g;

function stripEmDash(text: string, field: string, out: Violation[]): string {
  if (!text.includes(EM_DASH)) return text;
  out.push({ rule: "em-dash-in-prose", field });
  // An em dash that opens or closes the text turns into a leading or trailing ", " from the
  // replacement above; .trim() only removes whitespace, so the comma itself would survive as a
  // stray boundary character (verified: "\u2014 Steady, with one focus area\u2014" became
  // ", Steady, with one focus area,"). Strip a leading/trailing comma plus any whitespace it
  // left behind after the main replacement.
  return text
    .replace(EM_DASH_RUN, ", ")
    .trim()
    .replace(/^,+\s*/, "")
    .replace(/\s*,+$/, "");
}

/** Report-only heuristics. The text is never altered: "high" and "critical" appear in ordinary
 *  sentences, so a false positive here would silently delete good prose. */
function reportProse(text: string, field: string, out: Violation[]): void {
  const num = text.match(NUMERIC);
  if (num) out.push({ rule: "number-in-prose", field, detail: num[0] });
  const sev = text.match(SEVERITY_WORD);
  if (sev) out.push({ rule: "severity-word-in-prose", field, detail: sev[0].toLowerCase() });
}

/** Repair one prose string: em dash replacement then report-only checks. Resource scrubbing is
 *  handled by the callers, which differ in what they substitute. */
function cleanProse(text: string, field: string, out: Violation[]): string {
  const stripped = stripEmDash(text, field, out);
  reportProse(stripped, field, out);
  return stripped;
}

interface ScrubResult {
  list: string[];
  /** True when every entry leaked and the fallback sentence was substituted for the whole list:
   *  distinct from a partial drop, where the surviving entries are still real prose. */
  allSubstituted: boolean;
}

function scrubParagraphs(
  list: string[],
  field: string,
  tokens: string[],
  fallback: string,
  out: Violation[],
): ScrubResult {
  const kept: string[] = [];
  list.forEach((p, i) => {
    const hit = firstToken(p, tokens);
    if (hit) {
      out.push({ rule: "resource-id-in-prose", field: `${field}[${i}]`, matchLength: hit.length });
      return;
    }
    kept.push(cleanProse(p, `${field}[${i}]`, out));
  });
  return kept.length > 0 ? { list: kept, allSubstituted: false } : { list: [fallback], allSubstituted: true };
}

/** Keep only priorities that still cite at least one real candidate, then scrub prose. */
function enforcePriorities(
  priorities: BriefNarrative["priorities"],
  input: BriefInput,
  tokens: string[],
  out: Violation[],
): BriefNarrative["priorities"] {
  const byId = new Map(input.candidates.map((c) => [c.findingId, c]));
  const kept: BriefNarrative["priorities"] = [];
  priorities.forEach((p, i) => {
    const ids = p.findingIds.filter((id) => byId.has(id));
    if (ids.length === 0) {
      out.push({ rule: "priority-all-finding-ids-unknown", field: `priorities[${i}]` });
      return;
    }
    const dropped = p.findingIds.length - ids.length;
    if (dropped > 0) {
      out.push({
        rule: "priority-unknown-finding-id",
        field: `priorities[${i}]`,
        detail: String(dropped),
      });
    }
    // The substitute is the candidate's own code-rendered text, which is what the no-LLM
    // fallback path already ships. It is deliberately not re-checked; see the spec's
    // "Known limitation".
    const lead = byId.get(ids[0]!)!;
    const titleHit = firstToken(p.title, tokens);
    if (titleHit) {
      out.push({ rule: "resource-id-in-prose", field: `priorities[${i}].title`, matchLength: titleHit.length });
    }
    const rationaleHit = firstToken(p.rationale, tokens);
    if (rationaleHit) {
      out.push({ rule: "resource-id-in-prose", field: `priorities[${i}].rationale`, matchLength: rationaleHit.length });
    }
    // A leak in EITHER field substitutes BOTH with the candidate's own title/recommendation
    // pair, never a title from one source mixed with a rationale from another: that's exactly
    // the pair the no-LLM fallback path already ships together. The substitute is run through
    // the em dash repair only, never the full cleanProse: agent-authored titles routinely
    // carry a literal em dash (e.g. cost-watchdog's "{n} EBS gp2 volumes \u2014 gp3 migration
    // available"), and numbers in a code-rendered title are legitimate product output, not a
    // number-in-prose violation to report.
    const hit = titleHit ?? rationaleHit;
    kept.push({
      ...p,
      findingIds: ids,
      title: hit ? stripEmDash(lead.title, `priorities[${i}].title`, out) : cleanProse(p.title, `priorities[${i}].title`, out),
      rationale: hit
        ? stripEmDash(lead.recommendation, `priorities[${i}].rationale`, out)
        : cleanProse(p.rationale, `priorities[${i}].rationale`, out),
    });
  });
  return kept;
}

export function enforceBriefContract(
  narrative: BriefNarrative,
  input: BriefInput,
): ContractResult {
  const violations: Violation[] = [];
  const tokens = resourceTokens(input);

  const verdictHit = firstToken(narrative.executiveVerdict, tokens);
  if (verdictHit) {
    violations.push({ rule: "resource-id-in-prose", field: "executiveVerdict", matchLength: verdictHit.length });
  }
  // The substitute is the posture-derived verdict (matching composeSections' no-model path),
  // not "a detailed narrative is not available": that sentence is false when the paragraphs
  // beside it are the model's real prose, and this verdict is rendered as the report masthead,
  // the email H1 and preheader, and the Slack headline.
  const verdict = verdictHit
    ? verdictForPosture(input.posture.status)
    : cleanProse(narrative.executiveVerdict, "executiveVerdict", violations);

  let clause = narrative.complianceClause;
  if (clause !== null) {
    const clauseHit = firstToken(clause, tokens);
    if (clauseHit) {
      violations.push({ rule: "resource-id-in-prose", field: "complianceClause", matchLength: clauseHit.length });
      clause = null;
    } else {
      clause = cleanProse(clause, "complianceClause", violations);
    }
  }

  const executiveScrub = scrubParagraphs(
    narrative.executiveParagraphs, "executiveParagraphs", tokens, FALLBACK_EXECUTIVE, violations,
  );
  const technicalScrub = scrubParagraphs(
    narrative.technicalParagraphs, "technicalParagraphs", tokens, FALLBACK_TECHNICAL, violations,
  );

  return {
    narrative: {
      ...narrative,
      executiveVerdict: verdict,
      executiveParagraphs: executiveScrub.list,
      complianceClause: clause,
      technicalParagraphs: technicalScrub.list,
      pillarNotes: enforcePillarNotes(narrative.pillarNotes, input, tokens, violations),
      priorities: enforcePriorities(narrative.priorities, input, tokens, violations),
    },
    violations,
    executiveProseLost: executiveScrub.allSubstituted,
  };
}
