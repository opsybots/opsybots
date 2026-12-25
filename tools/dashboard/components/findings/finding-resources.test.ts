// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it, vi } from "vitest";
import { createElement, isValidElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { FindingResources, FindingResourcesView } from "./finding-resources";
import { useCopy, type CopyState } from "./copy-state";

vi.mock("./copy-state", () => ({ useCopy: vi.fn(() => ["idle", () => {}]) }));

type ViewProps = Parameters<typeof FindingResourcesView>[0];
const names = (n: number) => Array.from({ length: n }, (_, i) => `fn-${i + 1}`);
function props(over: Partial<ViewProps> = {}): ViewProps {
  const open = over.open ?? names(3);
  return {
    type: "aws:lambda:function",
    region: "us-east-1",
    headingRegion: "us-east-1",
    open,
    listed: open.length,
    total: open.length,
    suppressed: 0,
    all: false,
    onToggleAll: () => {},
    copy: "idle",
    onCopy: () => {},
    ...over,
  };
}
const view = (over?: Partial<ViewProps>) => renderToStaticMarkup(FindingResourcesView(props(over)));

const items = (html: string) => [...html.matchAll(/<li([^>]*)>(.*?)<\/li>/gs)].map((m) => m[1]!);
const hidden = (html: string) => items(html).filter((a) => /class="(?:[^"]* )?hidden(?: [^"]*)?"/.test(a)).length;
const toggle = (html: string) => /<button[^>]*aria-expanded="(true|false)"[^>]*>([^<]*)<\/button>/.exec(html);
/** The opening tag of the box that holds the list. */
const box = (html: string) => /<div([^>]*)><ul/.exec(html)![1]!;
const heading = (html: string) => /<h3[^>]*>(.*?)<\/h3>/s.exec(html)![1]!.replace(/<[^>]*>/g, "");
const liveRegion = (html: string) => /<div aria-live="polite"[^>]*>(.*?)<\/div>/s.exec(html)?.[1];
const REFUSED = "Your browser did not allow the copy. Select the names and copy them.";

type El = React.ReactElement<{ children?: ReactNode; className?: string; onClick?: () => void; "aria-expanded"?: boolean }>;
/** Every element in the tree, each with the elements around it. */
function walk(node: ReactNode, around: El[] = []): { el: El; around: El[] }[] {
  if (Array.isArray(node)) return node.flatMap((n) => walk(n, around));
  if (!isValidElement(node)) return [];
  const el = node as El;
  return [{ el, around }, ...walk(el.props.children, [...around, el])];
}

describe("FindingResourcesView", () => {
  it("shows seven names in full", () => {
    const html = view({ open: names(7) });
    expect(items(html)).toHaveLength(7);
    expect(hidden(html)).toBe(0);
    expect(html).not.toContain("Show all");
    expect(box(html)).not.toContain("max-h-80");
  });

  it("shows five of eight, with all eight in the page", () => {
    const html = view({ open: names(8) });
    expect(items(html)).toHaveLength(8);
    expect(hidden(html)).toBe(3);
    expect(toggle(html)?.slice(1)).toEqual(["false", "Show all 8"]);
    expect(box(html)).not.toContain("tabindex");
  });

  it("opens all of them in a box that scrolls, takes the focus and has a label", () => {
    const html = view({ open: names(8), all: true });
    expect(hidden(html)).toBe(0);
    expect(toggle(html)?.slice(1)).toEqual(["true", "Show fewer"]);
    expect(box(html)).toContain("max-h-80");
    expect(box(html)).toContain("overflow-y-auto");
    expect(box(html)).toContain('tabindex="0"');
    expect(box(html)).toContain('role="region"');
    expect(box(html)).toMatch(/aria-label="[^"]+"/);
  });

  it("toggles from one button", () => {
    for (const all of [false, true]) {
      const onToggleAll = vi.fn();
      const found = walk(FindingResourcesView(props({ open: names(8), all, onToggleAll }))).filter(
        ({ el }) => el.props["aria-expanded"] !== undefined,
      );
      expect(found).toHaveLength(1);
      found[0]!.el.props.onClick!();
      expect(onToggleAll).toHaveBeenCalledOnce();
    }
  });

  it("gives a repeated name its own key", () => {
    const keys = walk(FindingResourcesView(props({ open: ["fn-1", "fn-1"] })))
      .filter(({ el }) => el.type === "li")
      .map(({ el }) => el.key);
    expect(new Set(keys).size).toBe(2);
  });

  it("says how many of a capped list are listed", () => {
    const html = view({ open: names(200), listed: 200, total: 214 });
    expect(html).toContain("The first 200 of 214 are listed.");
  });

  it("says nothing about the cap when every name is listed", () => {
    expect(view()).not.toContain("are listed.");
  });

  it("never says the first none are listed", () => {
    expect(view({ open: [], listed: 0, total: 5 })).not.toContain("are listed.");
  });

  it("replaces the list when every listed one is suppressed and more were found", () => {
    const html = view({ open: [], listed: 200, suppressed: 200, total: 214 });
    expect(html).toContain(
      "All 200 listed resources are suppressed. The scan found 14 more than it can list, so this finding stays open.",
    );
    expect(html).not.toContain("<ul");
    expect(html).not.toContain("are listed.");
  });

  it("links a type the console can open, and says so", () => {
    const html = view({ type: "aws:ec2:instance", region: "eu-west-1", open: ["i-0abc"] });
    const link = /<a ([^>]*)>(.*?)<\/a>/s.exec(html)!;
    expect(link[1]).toContain(
      'href="https://eu-west-1.console.aws.amazon.com/ec2/home?region=eu-west-1#InstanceDetails:instanceId=i-0abc"',
    );
    expect(link[1]).toContain('target="_blank"');
    expect(link[1]).toContain('rel="noreferrer noopener"');
    expect(link[1]).toContain("min-h-6");
    expect(link[2]).toMatch(/<span aria-hidden="true"[^>]*> ↗<\/span>/);
    expect(link[2]).toMatch(/<span class="sr-only[^"]*"> \(opens the AWS console\)<\/span>/);
  });

  it("leaves a type with no link as plain text", () => {
    const html = view({ type: "aws:logs:log-group", open: ["/aws/lambda/orders"] });
    expect(html).toContain("/aws/lambda/orders");
    expect(html).not.toContain("<a ");
    expect(html).not.toContain("↗");
  });

  it("lets a long name wrap", () => {
    const html = view({ open: ["a".repeat(200)] });
    expect(items(html)[0]).toContain("break-all");
    expect(/^<div class="[^"]*min-w-0/.test(html)).toBe(true);
  });

  it("offers Copy names, in Technical only, from two names", () => {
    const found = walk(FindingResourcesView(props({ open: names(2) }))).find(
      ({ el }) => el.props.onClick && !("aria-expanded" in el.props),
    )!;
    expect(renderToStaticMarkup(found.el)).toContain("Copy names");
    expect(renderToStaticMarkup(found.el)).toContain("min-h-6");
    expect(found.around.some((a) => a.props.className?.includes("technical-only"))).toBe(true);
    expect(view({ open: names(1) })).not.toContain("Copy names");
  });

  it("copies when Copy names is clicked", () => {
    const onCopy = vi.fn();
    const button = walk(FindingResourcesView(props({ open: names(2), onCopy }))).find(
      ({ el }) => el.props.onClick && !("aria-expanded" in el.props),
    )!;
    button.el.props.onClick!();
    expect(onCopy).toHaveBeenCalledOnce();
  });

  it.each([
    ["idle", "Copy names", "Copied"],
    ["copied", "Copied", "Copy names"],
  ] as const)("when %s, the button holds both labels and names itself one", (copy, shown, other) => {
    const html = view({ copy });
    const label = (words: string) => new RegExp(`<span([^>]*)>${words}</span>`).exec(html)![1]!;
    expect(label(shown)).not.toMatch(/invisible|aria-hidden/);
    expect(label(other)).toContain("invisible");
    expect(label(other)).toContain('aria-hidden="true"');
    for (const words of [shown, other]) expect(label(words)).toContain("col-start-1 row-start-1");
  });

  it.each(["idle", "copied", "refused"] as CopyState[])("keeps the live region when %s", (copy) => {
    const region = liveRegion(view({ copy }));
    expect(region).toBeDefined();
    if (copy === "idle") expect(region).toBe("");
    if (copy === "copied") expect(region).toContain("Copied");
    if (copy === "refused") expect(region).toContain(REFUSED);
  });

  it("opens the whole list after a refused copy", () => {
    const html = view({ open: names(8), copy: "refused" });
    expect(html).toContain(REFUSED);
    expect(hidden(html)).toBe(0);
    // A button that could not close the list would do nothing.
    expect(toggle(html)).toBeNull();
  });

  it("heads the list with the count and the region", () => {
    expect(heading(view())).toBe("3 functions in us-east-1");
  });

  // The row falls back to the scan's own region, which the finding never claimed.
  it("heads it with no region when the finding records none, and still links", () => {
    const html = view({ type: "aws:s3:bucket", headingRegion: null });
    expect(heading(html)).toBe("3 buckets");
    expect(html).toContain("?region=us-east-1");
  });

  it("names one real resource under a heading with no number", () => {
    const html = view({ open: ["orders-worker"] });
    expect(heading(html)).toBe("Function in us-east-1");
    expect(items(html)).toHaveLength(1);
    expect(html).toContain("orders-worker");
  });

  it.each(["(none)", "(unknown)", "(account)", "(hub)"])("lists nothing for %s", (name) => {
    const html = view({ type: "aws:guardduty:detector", open: [name] });
    expect(heading(html)).toBe("Detector in us-east-1");
    expect(html).not.toContain(name);
    expect(html).not.toContain("<ul");
  });

  it("says nothing about the cap when the only name stands for no resource", () => {
    const html = view({ open: ["(none)"], listed: 1, total: 5 });
    expect(html).not.toContain("listed");
  });

  it("lists a name in parentheses beside a real one, and one only partly in them", () => {
    expect(items(view({ open: ["(unknown)", "fn-1"] }))).toHaveLength(2);
    for (const name of ["fn (old)", "(old) fn (new)"]) {
      expect(items(view({ open: [name] }))).toHaveLength(1);
    }
  });
});

describe("FindingResources", () => {
  it("starts closed, and copies the open names one per line", () => {
    const { all, onToggleAll, copy, onCopy, ...own } = props({ open: names(8) });
    const html = renderToStaticMarkup(createElement(FindingResources, own));
    expect(hidden(html)).toBe(3);
    expect(useCopy).toHaveBeenCalledWith(names(8).join("\n"));
  });
});
