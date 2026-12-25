// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { ROLES } from "@/lib/auth/roles";
import { Button } from "@/components/ui/button";
import { addMember, resendLogin, resetPassword, changeMemberRole, removeMember } from "./actions";
import { ScopeControl, ScopeAccountPicker, type ScopeAccountOption } from "./scope-control";

/**
 * One row of the member list. Every flag is decided on the server (page.tsx): this component
 * cannot read the install admin's address itself.
 */
export type CustomerMember = {
  membershipId: string;
  email: string;
  name: string | null;
  role: string;
  scoped: boolean;
  accountIds: string[];
  /** Their Cognito login is FORCE_CHANGE_PASSWORD: they have a temporary password, from Add member or
   *  a reset, and have not signed in with it. Resend is offered only then, because Cognito accepts
   *  RESEND in no other state, and Reset password only otherwise. */
  waitingForSignIn: boolean;
  /** The stack's AdminEmail. The next stack update would restore them, so removing or demoting
   *  them is not offered here, and the actions refuse it regardless. */
  installAdmin: boolean;
  /** The signed-in admin's own row. The server always refuses to remove yourself or reset your own
   *  password (removeMember, resetPassword), so neither is offered here; the role menu still is. */
  self: boolean;
};

const fieldClass =
  "rounded-lg border border-line bg-surface px-2.5 py-1.5 text-sm text-fg focus:border-accent focus:outline-hidden focus:ring-1 focus:ring-accent";
const selectSm =
  "rounded-md border border-line bg-surface px-2 py-1 text-xs text-fg focus:border-accent focus:outline-hidden focus:ring-1 focus:ring-accent";

/** What a reset does, shown before it is done. No hooks, so a test can render it open. */
export function ResetPasswordConfirm({
  id,
  email,
  agentAccess,
  disabled,
  onConfirm,
  onCancel,
}: {
  id: string;
  email: string;
  agentAccess: boolean;
  disabled: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  return (
    <div id={id} className="space-y-2 rounded-lg border border-line bg-surface-2 px-3 py-2">
      <p id={`${id}-effect`} className="max-w-prose text-xs text-fg">
        {`Amazon Cognito will email ${email} a temporary password. Their current password stops working, and they are signed out everywhere within an hour.`}
        {agentAccess ? " Any AI agent signed in as them has to be connected again." : null}
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant="outline"
          size="sm"
          disabled={disabled}
          aria-describedby={`${id}-effect`}
          onClick={onConfirm}
        >
          Reset and email them
        </Button>
        <Button variant="ghost" size="sm" disabled={disabled} onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </div>
  );
}

/**
 * The /members list and Add member form (spec 4.5): an admin creates the teammate's login directly
 * and Amazon Cognito emails them a temporary password. A member who has not used theirs yet shows as
 * waiting in the list, a member who forgot theirs is sent a new one by Reset password, and Remove is
 * how an unwanted member is withdrawn.
 */
export function CustomerMembersClient({
  members,
  accountOptions,
  agentAccess,
}: {
  members: CustomerMember[];
  accountOptions: ScopeAccountOption[];
  /** Whether people can connect AI agents, so a reset's warning names them only where they exist. */
  agentAccess: boolean;
}) {
  const router = useRouter();
  const [isPending, start] = useTransition();
  const [msg, setMsg] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("viewer");
  const [addScoped, setAddScoped] = useState(false);
  const [addSelected, setAddSelected] = useState<ReadonlySet<string>>(() => new Set());
  // Remove deletes the person's login as well as their membership, and a reset signs them out, so
  // each takes a second click. One state for both, so only one question can be open in the list.
  const [confirming, setConfirming] = useState<{ what: "remove" | "reset"; membershipId: string } | null>(null);
  const isConfirming = (what: "remove" | "reset", membershipId: string) =>
    confirming?.what === what && confirming.membershipId === membershipId;

  const run = (
    fn: () => Promise<{ ok: boolean; message?: string; notice?: string }>,
    onOk?: () => void,
    okNotice?: string,
  ) =>
    start(async () => {
      setMsg(null);
      setNotice(null);
      const r = await fn();
      if (!r.ok) {
        setMsg(r.message ?? "Something went wrong.");
        return;
      }
      onOk?.();
      // A server-composed notice (addMember) takes precedence over a caller's static one, since it
      // says what actually happened rather than assuming every Add creates a new login.
      const shown = r.notice ?? okNotice;
      if (shown) setNotice(shown);
      router.refresh();
    });

  // D2: an admin can never carry a scope, so an admin Add sends none even if
  // a selection was left over from an earlier role choice. addMember refuses it regardless.
  const addIsScoped = role !== "admin" && addScoped;

  return (
    <div className="space-y-6">
      {msg ? (
        <p className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200">
          {msg}
        </p>
      ) : null}
      {notice ? (
        <p className="rounded-lg border border-line bg-surface-2 px-3 py-2 text-sm text-fg">{notice}</p>
      ) : null}

      <section className="space-y-3 rounded-xl border border-line bg-surface p-4 shadow-xs">
        <h2 className="text-sm font-semibold text-fg">Add a teammate</h2>
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="email"
            placeholder="teammate@example.com"
            aria-label="Teammate's email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className={`${fieldClass} min-w-64 flex-1`}
          />
          <select
            value={role}
            aria-label="Teammate's role"
            onChange={(e) => setRole(e.target.value)}
            className={fieldClass}
          >
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>
          <Button
            variant="accent"
            size="sm"
            disabled={isPending}
            onClick={() => {
              run(
                () =>
                  addMember({
                    email,
                    role,
                    scoped: addIsScoped,
                    scopeAccountIds: addIsScoped ? [...addSelected] : [],
                  }),
                () => {
                  setEmail("");
                  setAddScoped(false);
                  setAddSelected(new Set());
                },
              );
            }}
          >
            Add member
          </Button>
        </div>
        {role !== "admin" ? (
          <ScopeAccountPicker
            idPrefix="add"
            scoped={addScoped}
            selected={addSelected}
            accountOptions={accountOptions}
            disabled={isPending}
            onScopedChange={(next) => {
              setAddScoped(next);
              if (!next) setAddSelected(new Set());
            }}
            onSelectedChange={setAddSelected}
          />
        ) : null}
      </section>

      <section className="space-y-2">
        <h2 className="text-sm font-semibold text-fg">Members</h2>
        <ul className="divide-y divide-line-subtle overflow-hidden rounded-xl border border-line bg-surface shadow-xs">
          {members.map((m) => (
            <li key={m.membershipId} className="flex flex-col gap-2 px-4 py-2.5 text-sm">
              <span className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
                <span className="flex min-w-0 flex-col">
                  <span className="truncate font-medium text-fg">{m.name ?? m.email}</span>
                  {m.name ? <span className="truncate text-xs text-fg-muted">{m.email}</span> : null}
                  {m.installAdmin ? (
                    <span className="text-xs text-fg-muted">Install admin, set by the stack</span>
                  ) : null}
                </span>
                <span className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
                  {m.waitingForSignIn ? (
                    <>
                      <span className="rounded-full border border-line px-2 py-0.5 text-[0.625rem] font-medium uppercase tracking-wide text-fg-muted">
                        Waiting for sign-in
                      </span>
                      <button
                        type="button"
                        disabled={isPending}
                        onClick={() =>
                          run(() => resendLogin(m.membershipId), undefined, `Sent ${m.email} a new temporary password.`)
                        }
                        className="text-xs font-medium text-fg-muted hover:text-fg hover:underline"
                      >
                        Resend
                      </button>
                    </>
                  ) : m.self ? null : (
                    <button
                      type="button"
                      disabled={isPending}
                      aria-expanded={isConfirming("reset", m.membershipId)}
                      aria-controls={`reset-${m.membershipId}`}
                      onClick={() =>
                        setConfirming(
                          isConfirming("reset", m.membershipId) ? null : { what: "reset", membershipId: m.membershipId },
                        )
                      }
                      className="text-xs font-medium text-fg-muted hover:text-fg hover:underline"
                    >
                      Reset password
                    </button>
                  )}
                  {m.installAdmin ? (
                    <span className="text-xs text-fg-muted">{m.role}</span>
                  ) : (
                    <>
                      <select
                        value={m.role}
                        disabled={isPending}
                        onChange={(e) => run(() => changeMemberRole(m.membershipId, e.target.value))}
                        className={selectSm}
                      >
                        {ROLES.map((r) => (
                          <option key={r} value={r}>
                            {r}
                          </option>
                        ))}
                      </select>
                      {m.self ? null : isConfirming("remove", m.membershipId) ? (
                        <>
                          <button
                            type="button"
                            disabled={isPending}
                            onClick={() => {
                              setConfirming(null);
                              run(() => removeMember(m.membershipId));
                            }}
                            className="text-xs font-medium text-status-risk hover:underline"
                          >
                            Remove and delete their login
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirming(null)}
                            className="text-xs text-fg-muted"
                          >
                            Cancel
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setConfirming({ what: "remove", membershipId: m.membershipId })}
                          className="text-xs font-medium text-status-risk hover:underline"
                        >
                          Remove
                        </button>
                      )}
                    </>
                  )}
                </span>
              </span>
              {/* The same two conditions as the button that opens it, so a refresh cannot leave it behind. */}
              {isConfirming("reset", m.membershipId) && !m.waitingForSignIn && !m.self ? (
                <ResetPasswordConfirm
                  id={`reset-${m.membershipId}`}
                  email={m.email}
                  agentAccess={agentAccess}
                  disabled={isPending}
                  onConfirm={() => {
                    setConfirming(null);
                    run(() => resetPassword(m.membershipId));
                  }}
                  onCancel={() => setConfirming(null)}
                />
              ) : null}
              {/* D2: an admin membership can never carry a scope, so admin rows get no control. */}
              {m.role !== "admin" ? (
                <ScopeControl
                  membershipId={m.membershipId}
                  initialScoped={m.scoped}
                  initialAccountIds={m.accountIds}
                  accountOptions={accountOptions}
                />
              ) : null}
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
