// SPDX-License-Identifier: Apache-2.0
import { NavIcon } from "@/components/sidebar/icons";
import { ProfileLink } from "@/components/profile-link";
import { appPath } from "@/lib/front-door";
import { avatarInitial } from "@/lib/users/display-name";

const MENU_ID = "user-menu";

const MENU_ROW =
  "flex w-full items-center gap-2.5 rounded-md px-2.5 py-2.5 text-left text-sm text-fg hover:bg-surface-2 md:py-2";

/**
 * Who is signed in, their profile, and Sign out.
 *
 * The browser's own popover: it opens and closes, answers Escape and a click elsewhere, and gives
 * focus back, without any script of ours. So Sign out, a plain form POST, still works before the
 * page's JavaScript has loaded or when it fails to.
 *
 * A name that could not be read leaves the menu and its Sign out in place: `label` is null then.
 */
export function UserMenuPanel({ label, email }: { label: string | null; email: string | null }) {
  return (
    <>
      <button
        type="button"
        popoverTarget={MENU_ID}
        aria-label={label ? `${label}: profile and sign out` : "Profile and sign out"}
        className="-mr-1.5 flex h-11 w-11 shrink-0 items-center justify-center rounded-full"
      >
        <span
          aria-hidden
          className="flex h-8 w-8 items-center justify-center rounded-full bg-accent/15 text-sm font-semibold text-accent-text transition-colors hover:bg-accent/25"
        >
          {label ? avatarInitial(label) : <NavIcon name="profile" />}
        </span>
      </button>
      {/* In the browser's top layer, so it is placed against the window: just under the top bar. */}
      <div
        id={MENU_ID}
        popover="auto"
        className="fixed inset-auto right-4 top-[4.25rem] w-64 max-w-[calc(100vw-2rem)] rounded-lg border border-line bg-surface p-1.5 text-fg shadow-lg md:right-6 md:top-[3.75rem]"
      >
        {label ? (
          <div className="mb-1.5 border-b border-line px-2.5 pb-2.5 pt-1.5">
            <div className="truncate text-sm font-medium" title={label}>{label}</div>
            {email && email !== label ? (
              <div className="truncate text-xs text-fg-muted" title={email}>{email}</div>
            ) : null}
          </div>
        ) : null}
        <ProfileLink className={MENU_ROW} />
        <form action={appPath("/api/auth/signout")} method="post">
          <button type="submit" className={MENU_ROW}>
            <span className="text-fg-muted"><NavIcon name="signout" /></span>
            Sign out
          </button>
        </form>
      </div>
    </>
  );
}
