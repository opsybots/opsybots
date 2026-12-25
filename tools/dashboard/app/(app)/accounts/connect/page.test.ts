// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import type { ReactElement } from "react";

vi.mock("@/lib/auth/rbac", () => ({ requireRole: vi.fn(async () => undefined) }));
vi.mock("./wizard", () => ({ ConnectWizard: () => null }));

import ConnectAccountPage from "./page";

async function wizardProps(searchParams: Record<string, string> = {}) {
  const page = (await ConnectAccountPage({ searchParams: Promise.resolve(searchParams) })) as ReactElement<{
    children: ReactElement<{ initialMode: string }>;
  }>;
  return page.props.children.props;
}

describe("the connect page opens the form the link asks for", () => {
  it("opens the existing-stack form for ?mode=existing", async () => {
    expect((await wizardProps({ mode: "existing" })).initialMode).toBe("existing");
  });
  it("opens the deploy form otherwise", async () => {
    expect((await wizardProps()).initialMode).toBe("deploy");
    expect((await wizardProps({ mode: "anything" })).initialMode).toBe("deploy");
  });
});
