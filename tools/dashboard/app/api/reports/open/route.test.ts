// SPDX-License-Identifier: Apache-2.0
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { NoAccessError } from "@/lib/auth/errors";

const { resolveTenant, listOptionsForTenant, setSelectedAccount } = vi.hoisted(() => ({
  resolveTenant: vi.fn(),
  listOptionsForTenant: vi.fn(),
  setSelectedAccount: vi.fn(),
}));
vi.mock("@/lib/tenancy/current-tenant", () => ({ resolveTenant }));
vi.mock("@/lib/tenancy/accounts-repo", () => ({ getAccountsRepo: () => ({ listOptionsForTenant }) }));
vi.mock("@/lib/multiaccount/select-action", () => ({ setSelectedAccount }));

import { GET } from "./route";

const BARE = "https://abc123.execute-api.us-east-1.amazonaws.com";
const SCOPE = { kind: "all" };
const open = (qs: string) => GET(new NextRequest(`${BARE}/app/api/reports/open?${qs}`));

beforeEach(() => {
  vi.stubEnv("APP_BASE_URL", "https://dash.example.com/app");
  resolveTenant.mockReset().mockResolvedValue({ tenantId: "t1", scope: SCOPE });
  listOptionsForTenant.mockReset().mockResolvedValue([{ accountId: "111122223333", label: "Prod" }]);
  setSelectedAccount.mockReset();
});
afterEach(() => vi.unstubAllEnvs());

describe("GET /api/reports/open", () => {
  it("selects a visible account, then redirects to the week's report on the request's host", async () => {
    const res = await open("account=111122223333&week=2026-06-15");
    expect(res.status).toBe(307);
    expect(res.headers.get("location")).toBe(`${BARE}/app/reports/2026-06-15`);
    expect(listOptionsForTenant).toHaveBeenCalledWith("t1", SCOPE);
    expect(setSelectedAccount).toHaveBeenCalledTimes(1);
    expect(setSelectedAccount).toHaveBeenCalledWith("111122223333");
  });

  // Next follows a redirect out of a Server Action itself, with no cookie jar, so a selection made
  // for that request would be lost and the report would be the wrong account's.
  it("answers an RSC request with an empty 204, and selects nothing", async () => {
    const url = `${BARE}/app/api/reports/open?account=111122223333&week=2026-06-15`;
    const res = await GET(new NextRequest(url, { headers: { RSC: "1" } }));
    expect(res.status).toBe(204);
    expect(await res.text()).toBe("");
    expect(res.headers.get("location")).toBeNull();
    expect(resolveTenant).not.toHaveBeenCalled();
    expect(listOptionsForTenant).not.toHaveBeenCalled();
    expect(setSelectedAccount).not.toHaveBeenCalled();
  });

  it("refuses an account this login cannot see, and selects nothing", async () => {
    const res = await open("account=444455556666&week=2026-06-15");
    expect(res.status).toBe(404);
    expect(await res.text()).toBe("This login cannot open that account.");
    expect(setSelectedAccount).not.toHaveBeenCalled();
  });

  it("refuses a login with no access with the same sentence", async () => {
    resolveTenant.mockRejectedValue(new NoAccessError());
    const res = await open("account=111122223333&week=2026-06-15");
    expect(res.status).toBe(404);
    expect(await res.text()).toBe("This login cannot open that account.");
    expect(setSelectedAccount).not.toHaveBeenCalled();
  });

  it.each([
    "account=12&week=2026-06-15",
    "account=111122223333",
    "account=111122223333&week=2026-6-1",
    "account=111122223333&week=//evil.com",
    "account=111122223333&week=2026-06-15/../x",
  ])("calls an incomplete link incomplete, and selects nothing: %s", async (qs) => {
    const res = await open(qs);
    expect(res.status).toBe(400);
    expect(await res.text()).toBe("This link is incomplete.");
    expect(resolveTenant).not.toHaveBeenCalled();
    expect(setSelectedAccount).not.toHaveBeenCalled();
  });
});
