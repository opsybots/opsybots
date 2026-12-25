// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { createElement } from "react";

// No DOM, so useEffect is a stand-in that keeps the effect for the test to run, as React would after
// the first paint, and hands back its cleanup. The document and the window are bare event targets.
const h = vi.hoisted(() => ({
  effects: [] as Array<() => void | (() => void)>,
  refresh: vi.fn(),
}));
vi.mock("react", async (importOriginal) => ({
  ...(await importOriginal<typeof import("react")>()),
  useEffect: (effect: () => void | (() => void)) => {
    h.effects.push(effect);
  },
}));
vi.mock("next/navigation", () => ({ useRouter: () => ({ refresh: h.refresh }) }));

import { RefreshOnReturn } from "./refresh-on-return";

let doc: EventTarget & { visibilityState: "visible" | "hidden" };
let win: EventTarget;

beforeEach(() => {
  h.effects.length = 0;
  h.refresh.mockReset();
  vi.useFakeTimers();
  doc = Object.assign(new EventTarget(), { visibilityState: "visible" as "visible" | "hidden" });
  win = new EventTarget();
  vi.stubGlobal("document", doc);
  vi.stubGlobal("window", win);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

/** Mounts the component as React would: runs its one effect and returns the cleanup. */
function mount(everyMs: number | null): () => void {
  RefreshOnReturn({ everyMs });
  expect(h.effects).toHaveLength(1);
  const cleanup = h.effects[0]!();
  expect(typeof cleanup).toBe("function");
  return cleanup as () => void;
}

/** The admin comes back to the tab: it becomes visible again. */
function showTab() {
  doc.visibilityState = "visible";
  doc.dispatchEvent(new Event("visibilitychange"));
}

describe("RefreshOnReturn", () => {
  it("renders nothing", () => {
    expect(renderToStaticMarkup(createElement(RefreshOnReturn, { everyMs: 60_000 }))).toBe("");
  });

  it("re-reads the page when its tab becomes visible again, and not when it is hidden", () => {
    mount(null);
    doc.visibilityState = "hidden";
    doc.dispatchEvent(new Event("visibilitychange"));
    expect(h.refresh).not.toHaveBeenCalled();
    showTab();
    expect(h.refresh).toHaveBeenCalledTimes(1);
  });

  it("re-reads the page when its window takes the focus back", () => {
    mount(null);
    win.dispatchEvent(new Event("focus"));
    expect(h.refresh).toHaveBeenCalledTimes(1);
  });

  it("re-reads once, not twice, when coming back fires both the visibility and the focus event", () => {
    mount(null);
    showTab();
    win.dispatchEvent(new Event("focus"));
    expect(h.refresh).toHaveBeenCalledTimes(1);
    // A later return is a new return.
    vi.advanceTimersByTime(5_000);
    win.dispatchEvent(new Event("focus"));
    expect(h.refresh).toHaveBeenCalledTimes(2);
  });

  it("re-reads the page every interval when it is given one", () => {
    mount(60_000);
    vi.advanceTimersByTime(59_999);
    expect(h.refresh).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(h.refresh).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(120_000);
    expect(h.refresh).toHaveBeenCalledTimes(3);
  });

  it("has no interval without one: only a return re-reads the page", () => {
    mount(null);
    vi.advanceTimersByTime(10 * 60_000);
    expect(h.refresh).not.toHaveBeenCalled();
  });

  it("stops listening and re-reading when it is unmounted", () => {
    const cleanup = mount(60_000);
    cleanup();
    showTab();
    win.dispatchEvent(new Event("focus"));
    vi.advanceTimersByTime(10 * 60_000);
    expect(h.refresh).not.toHaveBeenCalled();
  });
});
