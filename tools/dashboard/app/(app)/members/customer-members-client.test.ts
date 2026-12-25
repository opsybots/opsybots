// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

vi.mock("next/navigation", () => ({ useRouter: () => ({ refresh: () => {} }) }));
// The server actions and their import graph are not what these tests are about.
vi.mock("./actions", () => ({
  addMember: vi.fn(),
  resendLogin: vi.fn(),
  resetPassword: vi.fn(),
  changeMemberRole: vi.fn(),
  removeMember: vi.fn(),
}));
vi.mock("./scope-actions", () => ({ setMemberScope: vi.fn() }));

import { CustomerMembersClient, ResetPasswordConfirm, type CustomerMember } from "./customer-members-client";

function member(over: Pick<CustomerMember, "membershipId" | "email"> & Partial<CustomerMember>): CustomerMember {
  return {
    name: null,
    role: "viewer",
    scoped: false,
    accountIds: [],
    waitingForSignIn: false,
    installAdmin: false,
    self: false,
    ...over,
  };
}

// CustomerMembersClient uses hooks, so it renders through createElement, not as a plain call.
function html(members: CustomerMember[]): string {
  return renderToStaticMarkup(
    createElement(CustomerMembersClient, {
      members,
      accountOptions: [{ accountId: "111111111111", label: "prod" }],
      agentAccess: false,
    }),
  );
}

const selects = (out: string) => (out.match(/<select/g) ?? []).length;

describe("CustomerMembersClient", () => {
  it("offers Add member, and nothing about invitations", () => {
    const out = html([member({ membershipId: "m-1", email: "a@example.com" })]);
    expect(out).toContain("Add a teammate");
    expect(out).toContain("Add member");
    expect(out).not.toContain("Invite");
    expect(out).not.toContain("Pending invites");
  });

  // Resend and Reset are the same job in two states, so a row offers one or the other.
  it("offers Resend while a member is waiting to sign in, and Reset password once they have", () => {
    const waiting = html([member({ membershipId: "m-1", email: "new@example.com", waitingForSignIn: true })]);
    expect(waiting).toContain("Waiting for sign-in");
    expect(waiting).toContain(">Resend<");
    expect(waiting).not.toContain("Reset password");

    const signedIn = html([member({ membershipId: "m-2", email: "done@example.com" })]);
    expect(signedIn).not.toContain("Waiting for sign-in");
    expect(signedIn).not.toContain(">Resend<");
    expect(signedIn).toContain(">Reset password<");
  });

  it("offers Reset password for the install admin, but not on your own row", () => {
    const owner = html([member({ membershipId: "m-1", email: "owner@example.com", role: "admin", installAdmin: true })]);
    expect(owner).toContain(">Reset password<");

    const own = html([member({ membershipId: "m-2", email: "me@example.com", role: "admin", self: true })]);
    expect(own).not.toContain("Reset password");
  });

  it("asks first, so nothing about the reset's effects shows until Reset password is selected", () => {
    const out = html([member({ membershipId: "m-2", email: "done@example.com" })]);
    expect(out).toContain('aria-expanded="false"');
    expect(out).not.toContain("Reset and email them");
  });

  it("labels the install admin and offers no way to remove or demote them", () => {
    const owner = html([member({ membershipId: "m-1", email: "owner@example.com", role: "admin", installAdmin: true })]);
    expect(owner).toContain("Install admin, set by the stack");
    expect(owner).not.toContain(">Remove<");
    // Only the Add form's role menu: the install admin's row has none.
    expect(selects(owner)).toBe(1);

    const editor = html([member({ membershipId: "m-2", email: "carol@example.com", role: "editor" })]);
    expect(editor).not.toContain("Install admin, set by the stack");
    expect(editor).toContain(">Remove<");
    expect(selects(editor)).toBe(2);
  });

  it("offers no Remove on the signed-in admin's own row, but keeps the role menu", () => {
    const own = html([member({ membershipId: "m-1", email: "me@example.com", role: "admin", self: true })]);
    expect(own).not.toContain(">Remove<");
    expect(selects(own)).toBe(2); // the Add form's role menu, and this row's own

    const other = html([member({ membershipId: "m-2", email: "carol@example.com", role: "editor", self: false })]);
    expect(other).toContain(">Remove<");
  });

  it("gives the Add form's email input and role select an accessible name", () => {
    const out = html([member({ membershipId: "m-1", email: "a@example.com" })]);
    // renderToStaticMarkup HTML-escapes the apostrophe in the attribute value.
    expect(out).toContain("aria-label=\"Teammate&#x27;s email\"");
    expect(out).toContain("aria-label=\"Teammate&#x27;s role\"");
  });
});

describe("ResetPasswordConfirm", () => {
  const confirm = (agentAccess: boolean) =>
    renderToStaticMarkup(
      createElement(ResetPasswordConfirm, {
        id: "reset-m-2",
        email: "bob@example.com",
        agentAccess,
        disabled: false,
        onConfirm: () => {},
        onCancel: () => {},
      }),
    );

  it("says what the reset does before it is done", () => {
    const out = confirm(false);
    expect(out).toContain(
      "Amazon Cognito will email bob@example.com a temporary password. Their current password stops working, and they are signed out everywhere within an hour.",
    );
    expect(out).toContain(">Reset and email them<");
    expect(out).toContain(">Cancel<");
    expect(out).not.toContain("AI agent");
  });

  it("mentions AI agents only where agent access is on", () => {
    expect(confirm(true)).toContain("Any AI agent signed in as them has to be connected again.");
  });
});
