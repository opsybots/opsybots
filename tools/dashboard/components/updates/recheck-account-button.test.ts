// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";

// The same hook stand-ins as check-now-button.test.ts: one recording setter (the message), and a
// transition that runs the click's work at once.
const h = vi.hoisted(() => ({
  setters: [] as Array<ReturnType<typeof vi.fn>>,
  started: null as Promise<void> | null,
  pending: false,
  recheck: vi.fn(),
  refresh: vi.fn(),
}));
vi.mock("react", async (importOriginal) => ({
  ...(await importOriginal<typeof import("react")>()),
  useState: (initial: unknown) => {
    const set = vi.fn();
    h.setters.push(set);
    return [initial, set];
  },
  useTransition: () => [
    h.pending,
    (fn: () => Promise<void>) => {
      h.started = fn();
    },
  ],
}));
vi.mock("next/navigation", () => ({ useRouter: () => ({ refresh: h.refresh }) }));
vi.mock("@/app/(app)/settings/updates/actions", () => ({ recheckAccountAction: h.recheck }));

import { ACCOUNT_NOT_UPDATED_YET, CHECK_AGAIN, CHECKING } from "@/lib/updates/copy";
import { RecheckAccountButton } from "./recheck-account-button";

type Element = { props: { children?: unknown; onClick?: () => void } };
const ACCOUNT = "210987654321";

async function click() {
  h.setters.length = 0;
  const root = RecheckAccountButton({ accountId: ACCOUNT }) as unknown as Element;
  const setMessage = h.setters[0]!;
  const button = (root.props.children as Element[])[0]!;
  button.props.onClick!();
  await h.started;
  return { setMessage };
}

beforeEach(() => {
  h.recheck.mockReset();
  h.refresh.mockReset();
  h.started = null;
  h.pending = false;
});

describe("RecheckAccountButton", () => {
  it("is a button labelled Check again, the words the steps send the reader back to", () => {
    const html = renderToStaticMarkup(RecheckAccountButton({ accountId: ACCOUNT }));
    expect(html).toContain(`>${CHECK_AGAIN}</button>`);
    expect(html).not.toContain('disabled=""');
  });

  it("says it is checking, and cannot be clicked again, while the check runs", () => {
    h.pending = true;
    const html = renderToStaticMarkup(RecheckAccountButton({ accountId: ACCOUNT }));
    expect(html).toContain(`>${CHECKING}</button>`);
    expect(html).toContain('disabled=""');
  });

  it("rechecks this account and re-reads the page, which ticks the step off", async () => {
    h.recheck.mockResolvedValue({ ok: true, state: "done", reconciled: 1 });
    const { setMessage } = await click();
    expect(h.recheck).toHaveBeenCalledExactlyOnceWith(ACCOUNT);
    expect(h.refresh).toHaveBeenCalledTimes(1);
    expect(setMessage).toHaveBeenLastCalledWith(null);
  });

  it("says the account is not on the new version yet when it is still to do, and still re-reads the page", async () => {
    h.recheck.mockResolvedValue({ ok: true, state: "todo", reconciled: 0 });
    const { setMessage } = await click();
    expect(setMessage).toHaveBeenLastCalledWith(ACCOUNT_NOT_UPDATED_YET);
    expect(h.refresh).toHaveBeenCalledTimes(1);
  });

  it.each(["unknown", "waiting"] as const)(
    "says nothing of its own for an account that is %s: the re-read step says it",
    async (state) => {
      h.recheck.mockResolvedValue({ ok: true, state, reconciled: 0 });
      const { setMessage } = await click();
      expect(setMessage).toHaveBeenCalledTimes(1);
      expect(setMessage).toHaveBeenLastCalledWith(null);
      expect(h.refresh).toHaveBeenCalledTimes(1);
    },
  );

  it("shows a refusal and re-reads nothing", async () => {
    h.recheck.mockResolvedValue({ ok: false, message: "Admins only." });
    const { setMessage } = await click();
    expect(setMessage).toHaveBeenLastCalledWith("Admins only.");
    expect(h.refresh).not.toHaveBeenCalled();
  });
});
