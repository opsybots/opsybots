// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";

// No DOM in this suite, so the hooks are stand-ins that record what the button does with them:
// useState hands out one recording setter
// (the message), and useTransition runs the click's work at once and keeps its promise to await.
const h = vi.hoisted(() => ({
  setters: [] as Array<ReturnType<typeof vi.fn>>,
  started: null as Promise<void> | null,
  pending: false,
  checkNow: vi.fn(),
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
vi.mock("@/app/(app)/settings/updates/actions", () => ({ checkNowAction: h.checkNow }));

import { CHECK_NOW, CHECKING } from "@/lib/updates/copy";
import { CheckNowButton } from "./check-now-button";

type Element = { props: { children?: unknown; onClick?: () => void } };

async function click() {
  h.setters.length = 0;
  const root = CheckNowButton() as unknown as Element;
  const setMessage = h.setters[0]!;
  const button = (root.props.children as Element[])[0]!;
  button.props.onClick!();
  await h.started;
  return { setMessage };
}

beforeEach(() => {
  h.checkNow.mockReset();
  h.refresh.mockReset();
  h.started = null;
  h.pending = false;
});

describe("CheckNowButton", () => {
  it("is a button labelled Check now", () => {
    const html = renderToStaticMarkup(CheckNowButton());
    expect(html).toContain(`>${CHECK_NOW}</button>`);
    expect(html).toContain('type="button"');
    expect(html).not.toContain('disabled=""');
  });

  it("says it is checking, and cannot be clicked again, while the check runs", () => {
    h.pending = true;
    const html = renderToStaticMarkup(CheckNowButton());
    expect(html).toContain(`>${CHECKING}</button>`);
    expect(html).toContain('disabled=""');
  });

  it("re-reads the page when the check ran", async () => {
    h.checkNow.mockResolvedValue({ ok: true });
    const { setMessage } = await click();
    expect(h.checkNow).toHaveBeenCalledTimes(1);
    expect(h.refresh).toHaveBeenCalledTimes(1);
    expect(setMessage).toHaveBeenLastCalledWith(null);
  });

  it("shows the refusal and re-reads nothing when the check was refused", async () => {
    h.checkNow.mockResolvedValue({ ok: false, message: "Checked less than a minute ago. Try again in a minute." });
    const { setMessage } = await click();
    expect(setMessage).toHaveBeenLastCalledWith("Checked less than a minute ago. Try again in a minute.");
    expect(h.refresh).not.toHaveBeenCalled();
  });
});
