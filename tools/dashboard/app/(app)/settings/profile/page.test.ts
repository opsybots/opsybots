// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";

vi.mock("@/lib/tenancy/current-tenant", () => ({ resolveTenant: async () => ({ userId: "u-1" }) }));
vi.mock("@/lib/tenancy/users-repo", () => ({ getUsersRepo: () => ({ getName: async () => "Ada" }) }));
vi.mock("@/lib/auth/session", () => ({ getSession: async () => ({ email: "ada@acme.example" }) }));
vi.mock("@/lib/auth/cognito", () => ({ getMfaStatus: async () => ({ totpEnabled: false }) }));
vi.mock("@/lib/auth/cookies", () => ({ readAuthCookie: async () => null }));
// Client forms that reach the profile actions; not what these tests are about.
vi.mock("./name-form", () => ({ NameForm: () => null }));
vi.mock("./password-form", () => ({ PasswordForm: () => null }));
vi.mock("./two-factor", () => ({ TwoFactor: () => null }));

const { default: ProfileSettingsPage } = await import("./page");

async function render(): Promise<string> {
  return renderToStaticMarkup(await ProfileSettingsPage());
}

// OpsyBots cannot move a sign-in in a customer's own Cognito pool; the install's admin can (Remove,
// then Add member at the new address).
describe("/settings/profile email note", () => {
  it("points at the install's own admin, not at OpsyBots support", async () => {
    const html = await render();
    expect(html).toContain("Ask an admin if you need to sign in with a different address.");
    expect(html).not.toContain("Contact support");
  });
});
