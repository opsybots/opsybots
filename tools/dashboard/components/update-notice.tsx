// SPDX-License-Identifier: Apache-2.0
import "server-only";
import Link from "next/link";
import { CAPABILITIES, hasRole } from "@/lib/auth/rbac";
import { logOpsInfo, OPS_EVENTS } from "@/lib/observability/ops-event";
import { noticeFinish, noticeTarget, UPDATES_PAGE_PATH, type Notice } from "@/lib/updates/copy";
import { loadUpdateNotice, type UpdateNoticeVariant } from "@/lib/updates/load";

/**
 * The one update notice (customer-edition check-in and updates spec 4.7, "The notice"): a line at the
 * top of every (app) page, for admins only, because every step it leads to is an admin's. It is not
 * dismissible and goes away by itself when the update is done, and every link goes to Settings,
 * Updates, where the steps are.
 *
 * It replaced the Overview's agent upgrade banner, so there is never a second notice about the same
 * update. It offers the update, else the accounts still to update (`loadUpdateNotice`). It reads only
 * the stored release_check row and the active account list: no OpsyBots service, no release index, no
 * AWS client and no decrypt, so it costs no network call on any page.
 *
 * Calm by default. Only an update that carries security fixes takes the attention tone: an update
 * notice that shouts every time a routine release ships teaches people to ignore the one that matters.
 *
 * Decides for itself and never throws into the layout: a failed read renders
 * nothing and logs `updates_notice_failed` with the error name only.
 */
export async function UpdateNotice() {
  let variant: UpdateNoticeVariant | null;
  try {
    if (!(await hasRole(CAPABILITIES.administer))) return null;
    variant = await loadUpdateNotice();
  } catch (err) {
    logOpsInfo(OPS_EVENTS.updatesNoticeFailed, { error: err instanceof Error ? err.name : "unknown" });
    return null;
  }
  if (variant === null) return null;

  const { text, linkLabel } = words(variant);
  const attention = variant.kind === "target" && variant.security;
  return (
    <div
      className={
        attention
          ? "border-b border-status-attention/30 bg-status-attention/10 px-6 py-2 text-center text-sm text-fg"
          : "border-b border-accent/20 bg-accent/5 px-6 py-2 text-center text-sm text-fg"
      }
    >
      {text}{" "}
      <Link
        href={UPDATES_PAGE_PATH}
        className={
          attention
            ? "font-semibold underline underline-offset-2"
            : "font-semibold text-accent-text underline underline-offset-2"
        }
      >
        {linkLabel}
      </Link>
    </div>
  );
}

function words(variant: UpdateNoticeVariant): Notice {
  switch (variant.kind) {
    case "target":
      return noticeTarget(variant.version, variant.security);
    case "finish":
      return noticeFinish(variant.accountsLeft);
  }
}
