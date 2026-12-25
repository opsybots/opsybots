// SPDX-License-Identifier: Apache-2.0
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getUsersRepo } from "@/lib/tenancy/users-repo";
import { getSession } from "@/lib/auth/session";
import { getMfaStatus } from "@/lib/auth/cognito";
import { readAuthCookie } from "@/lib/auth/cookies";
import { ACCESS_TOKEN_COOKIE } from "@/lib/auth/cookie-names";
import { NameForm } from "./name-form";
import { PasswordForm } from "./password-form";
import { TwoFactor } from "./two-factor";

export const dynamic = "force-dynamic";

export default async function ProfileSettingsPage() {
  const { userId } = await resolveTenant();
  const [name, session] = await Promise.all([getUsersRepo().getName(userId), getSession()]);

  // A GetUser failure must not take down the whole profile page; treat an unreadable
  // status as "off", which offers setup rather than an incorrect "on".
  let totpEnabled = false;
  try {
    const token = await readAuthCookie(ACCESS_TOKEN_COOKIE);
    if (token) totpEnabled = (await getMfaStatus(token)).totpEnabled;
  } catch {
    totpEnabled = false;
  }

  return (
    <div className="space-y-6">
      <header className="space-y-1 border-b border-line pb-5">
        <h2 className="text-base font-semibold text-fg">Profile</h2>
        <p className="max-w-prose text-sm text-fg-muted">
          Your name, password, and two-factor authentication.
        </p>
      </header>

      <NameForm initial={name} />

      <div className="space-y-1 border-t border-line pt-6">
        <div className="text-sm font-medium text-fg">Email</div>
        <p className="text-sm text-fg-muted">{session?.email ?? "Unknown"}</p>
        {/* "Support" is OpsyBots, which cannot move a sign-in in a customer's own Cognito pool;
            the install's admin can. */}
        <p className="text-xs text-fg-muted">
          Your email is your sign-in and cannot be changed here. Ask an admin if you need to sign in
          with a different address.
        </p>
      </div>

      <div className="border-t border-line pt-6">
        <PasswordForm />
      </div>

      <div className="border-t border-line pt-6">
        <TwoFactor enabled={totpEnabled} />
      </div>
    </div>
  );
}
