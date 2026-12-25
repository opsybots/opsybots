// SPDX-License-Identifier: Apache-2.0
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { isValidElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { appPath } from "@/lib/front-door";
import { Button, type ButtonProps } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { CopyForAgentView } from "./copy-for-agent";
import { copyText, showCopyState, type CopyState } from "./copy-state";

const stubClipboard = (clipboard: unknown) => vi.stubGlobal("navigator", { clipboard });
afterEach(() => vi.unstubAllGlobals());

describe("copyText", () => {
  it("says copied only once the browser confirms", async () => {
    let confirm!: () => void;
    const writeText = vi.fn(() => new Promise<void>((r) => (confirm = r)));
    stubClipboard({ writeText });
    const report = vi.fn();
    const done = copyText("the text", report);
    expect(writeText).toHaveBeenCalledWith("the text");
    expect(report).not.toHaveBeenCalled();
    confirm();
    await done;
    expect(report.mock.calls).toEqual([["copied"]]);
  });

  it.each([
    ["refuses", { writeText: () => Promise.reject(new Error("NotAllowedError")) }],
    [
      "throws straight away",
      {
        writeText: () => {
          throw new Error("SecurityError");
        },
      },
    ],
    ["has no clipboard", undefined],
  ])("offers the text when the browser %s", async (_, clipboard) => {
    stubClipboard(clipboard);
    const report = vi.fn();
    await copyText("the text", report);
    expect(report.mock.calls).toEqual([["refused"]]);
  });
});

describe("showCopyState", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  /** What the button would show, and a way to report the next result of a click. */
  function button() {
    const timer = { current: undefined };
    const shown: { state: CopyState } = { state: "idle" };
    return { shown, report: (s: CopyState) => showCopyState(s, (x) => (shown.state = x), timer) };
  }

  it("goes back after two seconds", () => {
    const { shown, report } = button();
    report("copied");
    vi.advanceTimersByTime(1999);
    expect(shown.state).toBe("copied");
    vi.advanceTimersByTime(1);
    expect(shown.state).toBe("idle");
  });

  it("starts the time again on a new click", () => {
    const { shown, report } = button();
    report("copied");
    vi.advanceTimersByTime(1500);
    report("copied");
    vi.advanceTimersByTime(1999);
    expect(shown.state).toBe("copied");
    vi.advanceTimersByTime(1);
    expect(shown.state).toBe("idle");
  });

  it("keeps the text on the page after a refusal, even right after a copy", () => {
    const { shown, report } = button();
    report("copied");
    vi.advanceTimersByTime(500);
    report("refused");
    vi.advanceTimersByTime(60_000);
    expect(shown.state).toBe("refused");
  });
});

// CopyForAgentView uses no hooks, so it is called as a plain function.
const props = (
  state: CopyState,
  over: { clearsAfter?: string | null; children?: ReactNode } = {},
) => ({ state, text: "line one\nline two", clearsAfter: "Cost watchdog", onCopy: () => {}, ...over });
const view = (state: CopyState, over?: Parameters<typeof props>[1]) =>
  renderToStaticMarkup(CopyForAgentView(props(state, over)));
type BoxProps = { onFocus: (e: { currentTarget: { select: () => void } }) => void };
function find<P>(node: ReactNode, type: unknown): P | undefined {
  if (Array.isArray(node)) return node.map((n) => find<P>(n, type)).find(Boolean);
  if (!isValidElement<{ children?: ReactNode }>(node)) return undefined;
  return node.type === type ? (node.props as P) : find<P>(node.props.children, type);
}
const liveRegion = (html: string) => /<div aria-live="polite">(.*?)<\/div>/s.exec(html)?.[1];
const button = (html: string) => /<button[^>]*>.*?<\/button>/s.exec(html)![0];
/** The attributes of the span that holds one of the button's two labels. */
const label = (html: string, words: string) =>
  new RegExp(`<span([^>]*)>${words}</span>`).exec(button(html))?.[1];
const REFUSED = "Your browser did not allow the copy. Select this text and copy it.";
const INCLUDES = "The copy includes resource names and your account ID.";
const CLEARS = "Once fixed, this clears after the next Cost watchdog run.";

describe("CopyForAgentView", () => {
  it("offers the button and no text box before anything happens", () => {
    const html = view("idle");
    expect(html).not.toContain("<textarea");
    // On the page before the state changes, or a screen reader announces nothing.
    expect(liveRegion(html)).toBe("");
  });

  it("is the filled button, at the middle size", () => {
    const b = find<ButtonProps>(CopyForAgentView(props("idle")), Button)!;
    expect(b.variant ?? "default").toBe("default");
    expect(b.size ?? "md").toBe("md");
  });

  it.each([
    ["idle", "Copy for your agent", "Copied"],
    ["copied", "Copied", "Copy for your agent"],
    ["refused", "Copy for your agent", "Copied"],
  ] as const)("when %s, the button holds both labels and names itself one", (state, shown, hidden) => {
    const html = view(state);
    expect(label(html, shown)).toBeDefined();
    expect(label(html, shown)).not.toMatch(/invisible|aria-hidden/);
    expect(label(html, hidden)).toContain("invisible");
    expect(label(html, hidden)).toContain('aria-hidden="true"');
    // One cell, so the button is always as wide as the longer of the two.
    for (const words of [shown, hidden]) expect(label(html, words)).toContain("col-start-1 row-start-1");
  });

  it("says copied to a screen reader", () => {
    const html = view("copied");
    expect(liveRegion(html)).toContain("Copied");
    expect(html).not.toContain("<textarea");
  });

  it("offers the whole text in a read-only box when the copy is refused", () => {
    const html = view("refused");
    expect(liveRegion(html)).toContain(REFUSED);
    const box = /<textarea([^>]*)>([^<]*)<\/textarea>/.exec(html);
    expect(box?.[1]).toContain("readOnly");
    expect(box?.[1]).toContain('aria-label="Text to copy for your agent"');
    expect(box?.[2]).toBe("line one\nline two");
    expect(liveRegion(html)).not.toContain("Copied");
  });

  it("selects the whole text when the box gets the focus", () => {
    const box = find<BoxProps>(CopyForAgentView(props("refused")), Textarea);
    const select = vi.fn();
    box!.onFocus({ currentTarget: { select } });
    expect(select).toHaveBeenCalledOnce();
  });

  it.each(["idle", "copied"] as const)("says what it copies and when it clears, when %s", (state) => {
    // The agent's display name, not its ID.
    expect(view(state)).toContain(`>${INCLUDES} ${CLEARS}</p>`);
  });

  it.each(["idle", "copied"] as const)("leaves out the second sentence without an agent, when %s", (state) => {
    const html = view(state, { clearsAfter: null });
    expect(html).toContain(`>${INCLUDES}</p>`);
    expect(html).not.toContain("Once fixed");
  });

  it("gives the small line's place to the refusal", () => {
    const html = view("refused");
    expect(html).toContain(REFUSED);
    expect(html).not.toContain(INCLUDES);
    expect(html).not.toContain("Once fixed");
  });

  it.each(["idle", "copied", "refused"] as const)("offers the connection and drops the old lines when %s", (state) => {
    const html = view(state);
    const link = new RegExp(`<a ([^>]*href="${appPath("/settings/agent-access")}"[^>]*)>([^<]*)</a>`).exec(html);
    expect(link?.[2]).toBe("Or connect your agent");
    expect(link?.[1]).toContain("text-xs");
    expect(link?.[1]).toContain("min-h-6");
    expect(link?.[1]).toContain("text-accent-text");
    expect(html).not.toContain("so it can read findings itself");
    expect(html).not.toContain("goes to the company that runs your agent");
    expect(html).not.toContain("not on refresh");
  });

  it("puts its children between the button and the link", () => {
    const html = view("idle", { children: "THE-CHILDREN" });
    const at = html.indexOf("THE-CHILDREN");
    expect(at).toBeGreaterThan(html.indexOf("</button>"));
    expect(at).toBeLessThan(html.indexOf("Or connect your agent"));
  });
});
