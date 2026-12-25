// SPDX-License-Identifier: Apache-2.0
import { getMembershipsRepo } from "@/lib/tenancy/memberships-repo";
import { appPath } from "@/lib/front-door";

export const dynamic = "force-dynamic";

const page = { maxWidth: 480, margin: "80px auto", padding: "0 24px", fontFamily: "system-ui, sans-serif" } as const;
const heading = { fontSize: 20 } as const;
const button = {
  fontFamily: "inherit",
  fontSize: 15,
  padding: "10px 18px",
  borderRadius: 6,
  border: "1px solid #0f172a",
  background: "#0f172a",
  color: "#ffffff",
  cursor: "pointer",
} as const;

/**
 * Weekly-report unsubscribe, reachable without signing in (`/unsubscribe` is in the middleware
 * ALLOW_PREFIXES).
 *
 * THIS RENDER IS READ-ONLY, AND MUST STAY THAT WAY (#188). It used to call setWeeklyEmailByToken
 * during render, so a bare GET flipped the preference. Corporate mail security gateways
 * (SafeLinks/Defender, Mimecast, Barracuda, Proofpoint) fetch every link in inbound mail, so the
 * first weekly brief sent to a recipient behind one unsubscribed them with no user action and no
 * signal to anyone. The mutation now lives behind a POST to /api/unsubscribe/[token], which
 * doubles as the RFC 8058 one-click endpoint.
 *
 * The rendered state derives purely from the stored preference rather than a query parameter, so
 * there is nothing to forge, a refresh after unsubscribing still tells the truth, and "already
 * unsubscribed" stays distinguishable from a fresh visit.
 */
export default async function UnsubscribePage({ params }: { params: Promise<{ token: string }> }) {
  const { token } = await params;
  const membership = await getMembershipsRepo()
    .findByUnsubscribeToken(token)
    .catch(() => null);

  // No matching membership: a truncated, mistyped, or revoked link. Say so. The previous page
  // swallowed the result and rendered "Unsubscribed" regardless, telling the recipient their
  // preference had changed when nothing had.
  if (!membership) {
    return (
      <main style={page}>
        <h1 style={heading}>This unsubscribe link is not valid</h1>
        <p>
          It may have been truncated by your email client, or the account it belonged to may have
          been removed. You can manage weekly report emails from Settings, Notifications.
        </p>
      </main>
    );
  }

  if (!membership.weeklyEmail) {
    return (
      <main style={page}>
        <h1 style={heading}>Unsubscribed</h1>
        <p>
          You are unsubscribed from weekly report emails. You can turn them back on any time from
          Settings, Notifications.
        </p>
      </main>
    );
  }

  // A plain form POST, deliberately not a client component: this page is opened straight out of an
  // email client, so it must work with no JavaScript.
  return (
    <main style={page}>
      <h1 style={heading}>Unsubscribe from weekly report emails?</h1>
      <p>
        You will stop receiving the weekly report email. This does not affect your account, and you
        can turn it back on any time from Settings, Notifications.
      </p>
      <form method="post" action={appPath(`/api/unsubscribe/${encodeURIComponent(token)}`)}>
        <button type="submit" style={button}>
          Unsubscribe
        </button>
      </form>
    </main>
  );
}
