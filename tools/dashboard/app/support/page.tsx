// SPDX-License-Identifier: Apache-2.0
import { SUPPORT_DOCS_URL, SUPPORT_EMAIL } from "@/lib/support/links";

export const dynamic = "force-dynamic";

/**
 * /support: where to find answers and how to reach OpsyBots support, two links and nothing else
 * (customer-edition spec 4.8). Both links are user-initiated, so rendering this page makes no
 * request to OpsyBots and reads nothing. The two values live in lib/support/links.ts.
 */
export default function SupportPage() {
  return (
    <div className="space-y-6">
      <header className="space-y-1 border-b border-line pb-5">
        <h2 className="text-base font-semibold text-fg">Help</h2>
        <p className="max-w-prose text-sm text-fg-muted">
          Where to find answers, and how to reach OpsyBots support.
        </p>
      </header>
      <section className="space-y-1">
        <h3 className="text-sm font-semibold text-fg">Documentation</h3>
        <p className="max-w-prose text-sm text-fg-muted">
          Installing, connecting AWS accounts, and what each agent checks.
        </p>
        <a
          href={SUPPORT_DOCS_URL}
          target="_blank"
          rel="noreferrer noopener"
          className="text-sm text-accent-text hover:underline"
        >
          {SUPPORT_DOCS_URL}
        </a>
      </section>
      <section className="space-y-1">
        <h3 className="text-sm font-semibold text-fg">Email support</h3>
        <p className="max-w-prose text-sm text-fg-muted">
          Say what you were doing and include any reference code the dashboard showed. Leave out
          account ids, resource names and anything else you would not share outside your
          organization.
        </p>
        <a href={`mailto:${SUPPORT_EMAIL}`} className="text-sm text-accent-text hover:underline">
          {SUPPORT_EMAIL}
        </a>
      </section>
    </div>
  );
}
