// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it, vi } from "vitest";
import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { Finding } from "@/lib/schema/findings";

// The provider imports a server action, which reaches the tenancy database.
vi.mock("@/app/(app)/agents/[agent_id]/suppressions/actions", () => ({ addSuppression: vi.fn() }));

vi.mock("./suppress-from-finding", async (original) => {
  const actual = await original<typeof import("./suppress-from-finding")>();
  return { ...actual, useSuppressFromFinding: vi.fn(actual.useSuppressFromFinding) };
});

const { SuppressAction, ChangeSuppression } = await import("./suppress-action");
const { SuppressFromFindingProvider, useSuppressFromFinding } = await import("./suppress-from-finding");

const action = createElement(SuppressAction, { f: {} as Finding, agentId: "security-scanner" });
const change = createElement(ChangeSuppression, { agentId: "security-scanner" });
const forEditor = (el: ReactElement) =>
  renderToStaticMarkup(
    createElement(SuppressFromFindingProvider, { accountId: "111122223333", defaultAddedBy: "sam", children: el }),
  );

describe("for an editor", () => {
  it("offers to suppress", () => {
    expect(forEditor(action)).toMatch(/<button[^>]*type="button"[^>]*>Suppress<\/button>/);
  });

  it("opens the form for this finding when clicked", () => {
    const open = vi.fn();
    vi.mocked(useSuppressFromFinding).mockReturnValueOnce({ open });
    const f = {} as Finding;
    // Its one hook is mocked for this call, so it can be called as a plain function.
    const button = SuppressAction({ f, agentId: "security-scanner" }) as ReactElement<{ onClick: () => void }>;
    button.props.onClick();
    expect(open).toHaveBeenCalledExactlyOnceWith(f, "security-scanner");
  });

  it("links to the agent's suppressions", () => {
    expect(forEditor(change)).toMatch(/<a [^>]*href="[^"]*\/agents\/security-scanner\/suppressions"[^>]*>Change<\/a>/);
  });
});

describe("for a viewer, whose page mounts no provider", () => {
  it("renders neither", () => {
    expect(renderToStaticMarkup(action)).toBe("");
    expect(renderToStaticMarkup(change)).toBe("");
  });
});
