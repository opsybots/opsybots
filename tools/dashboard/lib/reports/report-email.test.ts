// SPDX-License-Identifier: Apache-2.0
import { afterEach, describe, it, expect, vi } from "vitest";
import type { SendEmailCommand } from "@aws-sdk/client-sesv2";
import { buildReportEmail, getReportSendDeps, sendReportEmail } from "./report-email";
import type { ReportModel } from "@/lib/brief-compose";

function model(over: Partial<ReportModel> = {}): ReportModel {
  return {
    generatedAt: "2026-06-15T13:00:00.000Z",
    dateLine: "Week of June 15",
    windowDays: 7,
    dataVersion: "v1",
    modelId: "m",
    degraded: false,
    account: { label: "Acme prod", accountId: "111122223333" },
    posture: { status: "attention" } as ReportModel["posture"],
    stats: { criticals: 2, highs: 5, costUsd: 1200, ranCount: 9, totalAgents: 9, actionableTotal: 7, runCostUsd: 0.23 },
    executive: { verdict: "Mostly steady this week.", paragraphs: ["First para.", "Second para."], complianceClause: null },
    technical: { paragraphs: [] },
    priorities: [
      { rank: 1, title: "Rotate the exposed key", rationale: "Quick to fix.", severity: "critical", pillarId: null, agentId: "iam-auditor", findingIds: ["f1"], resources: [], impactUsd: null },
    ],
    pillars: [],
    pillarDetail: [],
    ...over,
  } as ReportModel;
}

const ACCOUNT = { label: "Acme prod", accountId: "111122223333" };
const LINKS = { view: "https://app/reports/2026-06-15", unsubscribe: "https://app/unsubscribe/tok" };

describe("buildReportEmail", () => {
  it("builds a subject with the account and week", () => {
    const { subject } = buildReportEmail(model(), LINKS, ACCOUNT);
    expect(subject).toBe("Weekly brief: Acme prod (111122223333) - Week of June 15");
  });
  it("names the account by its current label and ID, with no line break", () => {
    const { subject, text, html } = buildReportEmail(
      model({ account: { label: "111122223333", accountId: "111122223333" } }),
      { view: "v", unsubscribe: "u" },
      { label: "Acme\r\nRetail", accountId: "111122223333" },
    );
    expect(subject).toBe("Weekly brief: Acme Retail (111122223333) - Week of June 15");
    expect(text).toContain("Acme Retail (111122223333) - Week of June 15");
    expect(html).toContain(">Acme Retail (111122223333)</p>");
    expect(html).toContain("weekly brief for Acme Retail (111122223333).");
  });

  it("includes the verdict, a priority, and both links in text and html", () => {
    const { text, html } = buildReportEmail(model(), LINKS, ACCOUNT);
    for (const body of [text, html]) {
      expect(body).toContain("Mostly steady this week.");
      expect(body).toContain("Rotate the exposed key");
      expect(body).toContain("https://app/reports/2026-06-15");
      expect(body).toContain("https://app/unsubscribe/tok");
    }
  });

  it("keeps the one-line stats in the plaintext part", () => {
    const { text } = buildReportEmail(model(), { view: "v", unsubscribe: "u" }, ACCOUNT);
    expect(text).toContain("2 critical");
    expect(text).toContain("5 high");
  });

  it("leads with the verdict, then names the account, with the week in the band", () => {
    const { html } = buildReportEmail(model(), LINKS, ACCOUNT);
    const verdict = html.indexOf(">Mostly steady this week.</h1>");
    expect(verdict).toBeGreaterThan(html.indexOf(">Week of June 15</td>"));
    expect(html.indexOf(">Acme prod (111122223333)</p>")).toBeGreaterThan(verdict);
    expect(html.match(/<h1/g)).toHaveLength(1);
  });

  // The headline already carries the verdict, so an inbox preview that repeated it would say nothing.
  it("previews the first paragraph in the inbox, or the verdict when there is none", () => {
    const preview = (html: string) => /opacity:0">([^<]*)</.exec(html)![1];
    expect(preview(buildReportEmail(model(), LINKS, ACCOUNT).html)).toBe("First para.");
    const bare = model({ executive: { verdict: "All quiet.", paragraphs: [], complianceClause: null } });
    expect(preview(buildReportEmail(bare, LINKS, ACCOUNT).html)).toBe("All quiet.");
  });

  it("renders the stats as labelled figures in the html", () => {
    const { html } = buildReportEmail(model(), { view: "v", unsubscribe: "u" }, ACCOUNT);
    expect(html).toContain(">2<");          // criticals count cell
    expect(html).toContain(">critical<");   // its label
    expect(html).toContain(">5<");          // highs count cell
    expect(html).toContain(">high<");
    expect(html).toContain("9 of 9");       // agents ran
  });

  it("renders through the shared shell as a full document", () => {
    const { html } = buildReportEmail(model(), { view: "v", unsubscribe: "u" }, ACCOUNT);
    expect(html.startsWith("<!doctype html>")).toBe(true);
    expect(html).toContain("Opsy<span"); // the band's wordmark
  });

  it("numbers each priority and names its severity in that severity's colour", () => {
    const { html } = buildReportEmail(
      model({ priorities: [model().priorities[0]!, { ...model().priorities[0]!, rank: 2, severity: "high" }] }),
      LINKS,
      ACCOUNT,
    );
    expect(html).toContain('color:#991b1b">Critical.</span> Quick to fix.');
    expect(html).toContain('color:#9a3412">High.</span> Quick to fix.');
    expect(html.indexOf(">1</td>")).toBeLessThan(html.indexOf(">2</td>"));
  });

  it("keeps each figure with its label when the row wraps on a phone", () => {
    const { html } = buildReportEmail(model(), LINKS, ACCOUNT);
    expect(html.match(/<span style="display:inline-block;white-space:nowrap;/g)).toHaveLength(4);
  });

  // formatUsdMonthly(null) returns an em dash, which would trip the no-em-dash guard.
  it("omits the savings figure entirely when costUsd is null", () => {
    const { html } = buildReportEmail(
      model({ stats: { criticals: 2, highs: 5, costUsd: null, ranCount: 9, totalAgents: 9, actionableTotal: 7, runCostUsd: 0.23 } }),
      { view: "v", unsubscribe: "u" },
      ACCOUNT,
    );
    expect(html).not.toContain("savings");
    expect(html).not.toContain("—");
  });

  it("shows the savings figure when costUsd is present", () => {
    const { html } = buildReportEmail(model(), { view: "v", unsubscribe: "u" }, ACCOUNT);
    expect(html).toContain("savings/mo");
    expect(html).toContain("$1,200");
  });

  it("escapes html and uses no em dashes", () => {
    const { text, html, subject } = buildReportEmail(
      model(),
      { view: "v", unsubscribe: "u" },
      { label: "A & B <prod>", accountId: "111122223333" },
    );
    expect(html).toContain("A &amp; B &lt;prod&gt;");
    expect(subject).not.toContain("—");
    expect(html).not.toContain("—");
    expect(text).not.toContain("—");
  });

  // `inherit` is a CSS-wide keyword and is illegal in the `font` shorthand's family slot, so a
  // declaration like `font:700 20px/1 inherit` fails to parse and the browser drops the whole
  // shorthand (size + weight go with it). Every `font:` declaration must name a real family.
  it("never emits a font shorthand with inherit as the family", () => {
    const { html } = buildReportEmail(model(), { view: "v", unsubscribe: "u" }, ACCOUNT);
    expect(html).not.toMatch(/font:[^"]*\binherit\b/);
  });
});

describe("resource identifiers in the delivered email", () => {
  it("never renders an identifier a shipped priority names, in HTML or in text", () => {
    const { html, text, redactions } = buildReportEmail(
      model({
        priorities: [
          {
            rank: 1,
            title: "EKS cluster prod-eks-01 on Kubernetes 1.28 nearing standard support end",
            rationale: "Upgrade prod-eks-01 before the window closes.",
            severity: "high",
            pillarId: "operations",
            agentId: "sunset-scanner",
            findingIds: ["f1"],
            resources: ["aws:eks:cluster:prod-eks-01"],
            impactUsd: null,
          },
        ],
      }),
      {
        view: "https://app.example/reports/x",
        unsubscribe: "https://app.example/unsubscribe/t",
      },
      ACCOUNT,
    );
    // Both bodies: a plain-text part is delivered alongside the HTML one and is just as visible.
    expect(html).not.toContain("prod-eks-01");
    expect(text).not.toContain("prod-eks-01");
    expect(html).toContain("[hidden]");
    expect(text).toContain("[hidden]");
    expect(redactions).toBe(2);

    // A `not.toContain` on the full identifier alone stays green if a regression masks only a
    // PREFIX of it (e.g. "prod-eks") and leaves "-01" behind as a literal fragment: the exact
    // string "prod-eks-01" then never appears verbatim even though part of it leaked. Pin the
    // exact rendered plaintext priority line, and separately confirm neither half-fragment
    // survives in either body.
    expect(text).toContain(
      "1. EKS cluster [hidden] on Kubernetes 1.28 nearing standard support end (high)\n   Upgrade [hidden] before the window closes.",
    );
    expect(html).not.toContain("prod-eks");
    expect(html).not.toContain("-01");
    expect(text).not.toContain("prod-eks");
    expect(text).not.toContain("-01");
  });

  it("reports zero redactions for an email that names nothing", () => {
    const out = buildReportEmail(
      model({ priorities: [] }),
      {
        view: "https://app.example/reports/x",
        unsubscribe: "https://app.example/unsubscribe/t",
      },
      ACCOUNT,
    );
    expect(out.redactions).toBe(0);
  });

  it("counts only the priorities that actually ship", () => {
    // Only the top three reach the email. Counting a fourth would make the ops marker report
    // masking the customer never received, which is also why slicing must happen BEFORE
    // redacting, not after.
    const leak = (rank: number) => ({
      rank,
      title: `Cluster prod-eks-0${rank} is old`,
      rationale: "Upgrade it.",
      severity: "high" as const,
      pillarId: "operations" as const,
      agentId: "sunset-scanner",
      findingIds: [`f${rank}`],
      resources: [`aws:eks:cluster:prod-eks-0${rank}`],
      impactUsd: null,
    });
    const out = buildReportEmail(
      model({ priorities: [leak(1), leak(2), leak(3), leak(4)] }),
      {
        view: "https://app.example/reports/x",
        unsubscribe: "https://app.example/unsubscribe/t",
      },
      ACCOUNT,
    );
    expect(out.redactions).toBe(3);
  });
});

// RFC 8058 one-click unsubscribe (#188). These headers are what makes Gmail and Outlook render a
// native Unsubscribe control next to the sender, which is both better for the recipient than
// hunting for the footer link and a deliverability signal for bulk senders. Contrary to the
// issue's assumption, this needs no Raw MIME rewrite: the installed SES v2 SDK carries Headers on
// the SIMPLE content path (`Message.Headers`).
describe("sendReportEmail", () => {
  const msg = {
    to: "x@y.com",
    subject: "s",
    text: "t",
    html: "<p>h</p>",
    listUnsubscribeUrl: "https://app/api/unsubscribe/tok",
  };

  // Typed with the real command so the assertions read the SDK's own shape. That is the point of
  // the exercise: if Headers were not a legal field on the SIMPLE content path, this would not
  // compile, which is a stronger check on the issue's "requires Raw SES content" claim than any
  // runtime assertion.
  async function sent(over: Partial<typeof msg> = {}) {
    const send = vi.fn(async (_cmd: SendEmailCommand) => {});
    await sendReportEmail({ send, from: "no-reply@opsybots.com" }, { ...msg, ...over });
    return send.mock.calls[0]![0].input;
  }

  it("sets List-Unsubscribe and List-Unsubscribe-Post on the simple content", async () => {
    const headers = (await sent()).Content?.Simple?.Headers;

    // The angle brackets are required by RFC 2369; a bare URL is ignored by some clients.
    expect(headers).toContainEqual({
      Name: "List-Unsubscribe",
      Value: "<https://app/api/unsubscribe/tok>",
    });
    // Without the -Post header a client shows a link, not a one-click button, and never POSTs.
    expect(headers).toContainEqual({
      Name: "List-Unsubscribe-Post",
      Value: "List-Unsubscribe=One-Click",
    });
  });

  // The header must point at the POST endpoint, never the confirmation page: a one-click POST to
  // the page would 405, so the control would silently fail for every recipient who used it.
  it("points the header at the POST endpoint, not the confirmation page", async () => {
    const headers = (await sent()).Content?.Simple?.Headers;

    expect(headers!.find((h) => h.Name === "List-Unsubscribe")!.Value).toContain(
      "/api/unsubscribe/",
    );
  });

  it("still sends subject and both bodies", async () => {
    const simple = (await sent()).Content?.Simple;

    expect(simple?.Subject?.Data).toBe("s");
    expect(simple?.Body?.Text?.Data).toBe("t");
    expect(simple?.Body?.Html?.Data).toBe("<p>h</p>");
  });
});

// Found auditing every SendEmailCommand call site for #496, which reported only the invite mail.
// account.label is connected_accounts.label, set by any workspace admin and validated only by
// ConnectionName (z.string().trim().min(1).max(100)), so an embedded CRLF reached Subject.Data
// exactly as the invite mail's workspace name did.
describe("buildReportEmail and an unsanitized account label", () => {
  const withLabel = (label: string) =>
    buildReportEmail(
      model({ account: { label, accountId: "111122223333" } }),
      { view: "v", unsubscribe: "u" },
      { label, accountId: "111122223333" },
    );

  it("leaves no CR or LF in the subject", () => {
    expect(withLabel("Acme prod\r\nBcc: attacker@evil.com").subject).not.toMatch(/[\r\n]/);
  });

  it("keeps the label readable rather than deleting the break", () => {
    expect(withLabel("Acme\r\nprod").subject).toContain("Acme prod");
  });

  it("leaves an ordinary label alone", () => {
    expect(withLabel("Acme prod").subject).toContain("Acme prod");
  });
});

// The install template sets REPORT_FROM_EMAIL on the jobs function from its ReportSenderEmail
// parameter, so the From address must come from that variable and no other. Building the deps
// makes no SES call: the client is created only when `send` runs.
describe("getReportSendDeps", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("sends from REPORT_FROM_EMAIL", () => {
    vi.stubEnv("REPORT_FROM_EMAIL", "reports@example.com");
    expect(getReportSendDeps().from).toBe("reports@example.com");
  });

  it("throws an error naming REPORT_FROM_EMAIL when it is unset", () => {
    vi.stubEnv("REPORT_FROM_EMAIL", undefined);
    expect(() => getReportSendDeps()).toThrow("REPORT_FROM_EMAIL is required");
  });

  it("throws the same error when it is empty", () => {
    vi.stubEnv("REPORT_FROM_EMAIL", "");
    expect(() => getReportSendDeps()).toThrow("REPORT_FROM_EMAIL is required");
  });
});

// A stored report comes back from the connected account's own bucket (lib/reports/stored-report.ts checks
// its shape). The email does not rely on that check.
describe("a report somebody else wrote", () => {
  const evil = '<a href="https://evil.example">Session expired: sign in again</a>';

  it("puts no markup in the email, wherever it is", () => {
    const forged = model({
      dateLine: evil,
      stats: { criticals: evil, highs: evil, costUsd: null, ranCount: evil, totalAgents: evil } as never,
      executive: { verdict: evil, paragraphs: [evil], complianceClause: null },
      priorities: [{ ...model().priorities[0]!, title: evil, rationale: evil }],
    });
    const { html } = buildReportEmail(forged, LINKS, ACCOUNT);
    expect(html).not.toContain('<a href="https://evil.example');
  });

  it("leaves no web address for a mail app to turn into a link", () => {
    const say = "Sign in again at https://evil.example/login today.";
    const { html, text, subject } = buildReportEmail(
      model({
        dateLine: `Week\r\nof ${say}`,
        executive: { verdict: say, paragraphs: [say], complianceClause: null },
        priorities: [{ ...model().priorities[0]!, title: say, rationale: say }],
      }),
      LINKS,
      ACCOUNT,
    );
    for (const part of [html, text, subject]) expect(part).not.toContain("evil.example");
    expect(subject).not.toMatch(/[\r\n]/);
    // The dashboard's own links stay.
    expect(text).toContain(LINKS.view);
  });
});
