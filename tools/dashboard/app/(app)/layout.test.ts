// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { Suspense, isValidElement, type ReactElement, type ReactNode } from "react";

// AppLayout returns an un-invoked element tree, so none of these bodies run; they exist so the
// layout's imports resolve without a router, a database or AWS.
const requireTenantAccess = vi.hoisted(() => vi.fn(async () => undefined));
vi.mock("@/lib/entitlement/guard", () => ({ requireTenantAccess }));
vi.mock("@/lib/tenancy/request-context", () => ({ resolveRequestContext: vi.fn() }));
vi.mock("@/lib/aws/sts", () => ({ getCallerIdentity: vi.fn() }));
vi.mock("next/headers", () => ({ cookies: vi.fn() }));
vi.mock("@/lib/tenancy/current-tenant", () => ({ resolveTenant: vi.fn() }));
vi.mock("@/components/sidebar/sidebar", () => ({ Sidebar: () => null }));
vi.mock("@/components/sidebar/app-nav", () => ({ AppFrame: () => null }));
vi.mock("@/components/top-bar", () => ({ TopBar: () => null }));
vi.mock("@/lib/updates/load", () => ({ loadUpdateNotice: vi.fn() }));

import AppLayout from "./layout";
import { UpdateNotice } from "@/components/update-notice";

/** Every Suspense boundary in the tree, in document order. */
function boundaries(node: ReactNode, out: ReactElement[] = []): ReactElement[] {
  if (Array.isArray(node)) {
    for (const child of node) boundaries(child, out);
    return out;
  }
  if (!isValidElement(node)) return out;
  if (node.type === Suspense) out.push(node);
  boundaries((node.props as { children?: ReactNode }).children, out);
  return out;
}

const childType = (boundary: ReactElement) => {
  const child = (boundary.props as { children?: ReactNode }).children;
  return isValidElement(child) ? child.type : null;
};

describe("(app) layout", () => {
  it("lets nobody in before the membership check answers", async () => {
    requireTenantAccess.mockRejectedValueOnce(new Error("REDIRECT:/no-access"));
    await expect(AppLayout({ children: null })).rejects.toThrow("REDIRECT:/no-access");
  });

  // Check-in and updates spec 4.7, "The notice": one line on every (app) page. It reads the
  // database, so it streams in its own boundary and a slow read never holds the page; its fallback is nothing, so the page does not jump for the admins who never see it.
  it("mounts the update notice alone in its own Suspense boundary", async () => {
    const found = boundaries(await AppLayout({ children: null }));
    const types = found.map(childType);
    const at = types.indexOf(UpdateNotice);
    expect(at).toBeGreaterThan(-1);
    const own = found[at]!;
    expect((own.props as { fallback?: unknown }).fallback).toBeNull();
    expect(isValidElement((own.props as { children?: ReactNode }).children)).toBe(true);
  });
});
