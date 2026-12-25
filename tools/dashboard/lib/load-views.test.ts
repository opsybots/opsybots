// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, afterEach } from "vitest";
import { clientsFor, type AccountContext } from "@/lib/aws/client";
import { config } from "@/lib/config";
import { emptySource } from "@/lib/aws/source";

vi.mock("next/headers", () => ({
  cookies: async () => ({ get: () => undefined }),
}));

vi.mock("@/lib/tenancy/current-tenant", () => ({
  resolveTenant: async () => ({
    tenantId: "t1",
    scope: { kind: "all" },
  }),
}));

// Never actually queried below (resolveRequestContext is replaced in every test), but
// request-context.ts calls getDb() unconditionally to build the repo.
vi.mock("@/lib/tenancy/db", () => ({ getDb: () => ({}) }));

import * as requestContext from "@/lib/tenancy/request-context";
import { loadShell } from "@/lib/load-views";

/** Mirrors request-context.ts's own (unexported) emptyContext(), for the test that replaces
 *  resolveRequestContext outright rather than exercising the real empty-scope guard (which
 *  lib/tenancy/request-context.test.ts already covers directly). */
function emptyContextFixture(): AccountContext {
  return {
    accountId: null,
    label: "no accounts",
    region: config.region,
    resourcePrefix: config.resourcePrefix,
    bucket: "none",
    clients: clientsFor({ region: config.region }),
    source: emptySource(),
  };
}

afterEach(() => {
  vi.restoreAllMocks();
});

// SF-07: the report surfaces have no scope logic of their own. They are scoped ONLY because
// they resolve through resolveRequestContext. If someone gives them a direct account lookup,
// scoping silently stops covering the weekly brief, and nothing else would notice.
describe("loadShell scope wiring (SF-07)", () => {
  it("loadShell resolves its context through resolveRequestContext", async () => {
    const spy = vi.spyOn(requestContext, "resolveRequestContext").mockResolvedValue(emptyContextFixture());
    await loadShell();
    expect(spy).toHaveBeenCalled();
  });

  it("loadShell hands back the empty context for a scoped member with no accounts", async () => {
    vi.spyOn(requestContext, "resolveRequestContext").mockResolvedValue(emptyContextFixture());
    const { ctx } = await loadShell();
    expect(ctx.accountId).toBeNull();
    expect(ctx.bucket).toBe("none");
  });
});
