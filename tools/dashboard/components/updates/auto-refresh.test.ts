// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { createElement } from "react";

// No DOM, so useEffect is a stand-in that keeps the effect for the test to run, as React would after
// the first paint, and hands back its cleanup.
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

import { AutoRefresh } from "./auto-refresh";

beforeEach(() => {
  h.effects.length = 0;
  h.refresh.mockReset();
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

describe("AutoRefresh", () => {
  it("renders nothing", () => {
    expect(renderToStaticMarkup(createElement(AutoRefresh, { everyMs: 15_000 }))).toBe("");
  });

  it("re-reads the page every interval, and stops when it is unmounted", () => {
    AutoRefresh({ everyMs: 15_000 });
    expect(h.effects).toHaveLength(1);
    const cleanup = h.effects[0]!();

    vi.advanceTimersByTime(14_999);
    expect(h.refresh).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(h.refresh).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(30_000);
    expect(h.refresh).toHaveBeenCalledTimes(3);

    expect(typeof cleanup).toBe("function");
    (cleanup as () => void)();
    vi.advanceTimersByTime(60_000);
    expect(h.refresh).toHaveBeenCalledTimes(3);
  });
});
