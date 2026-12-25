// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";

vi.mock("@/lib/tenancy/current-tenant", () => ({
  resolveTenant: async () => ({ name: "Acme", role: "admin" }),
}));
// The client component reaches the workspace action; only its presence is asserted. The stub
// renders the hint too, so the page's sentence is provable here.
vi.mock("./rename-form", () => ({
  RenameForm: ({ hint }: { hint: string }) => `rename-form-stub:${hint}`,
}));

const { default: WorkspaceSettingsPage } = await import("./page");

async function render(): Promise<string> {
  return renderToStaticMarkup(await WorkspaceSettingsPage());
}

describe("/settings/workspace", () => {
  it("offers Rename and no membership controls", async () => {
    const html = await render();
    expect(html).toContain("rename-form-stub");
    expect(html).toContain("Your workspace name.");
    expect(html).not.toContain("membership");
  });

  it("passes a rename hint that names only the sidebar", async () => {
    const html = await render();
    expect(html).toContain("Shown in the sidebar.");
    expect(html).not.toContain("invitation emails");
  });
});
