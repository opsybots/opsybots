// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { appUrl } from "@/lib/app-url";
import { authRedirectBase } from "./redirect-base";

const apiGatewayReq = { url: "https://abc123.execute-api.us-east-1.amazonaws.com/app/api/auth/signout" };

// Customer-edition C decision 13: the converter takes Host from API Gateway, so the request's own
// origin is the host the browser used, and staying on it keeps a user on whichever URL they are on.
describe("authRedirectBase", () => {
  beforeEach(() => {
    vi.stubEnv("APP_BASE_URL", "https://dash.example.com/app");
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("is the request's own origin plus /app, whatever APP_BASE_URL says", () => {
    expect(authRedirectBase(apiGatewayReq)).toBe("https://abc123.execute-api.us-east-1.amazonaws.com/app");
    expect(appUrl("/login", authRedirectBase(apiGatewayReq))).toBe(
      "https://abc123.execute-api.us-east-1.amazonaws.com/app/login",
    );
  });

  it("is the request's own origin plus /app when APP_BASE_URL is unset or empty", () => {
    for (const value of [undefined, ""]) {
      vi.stubEnv("APP_BASE_URL", value);
      expect(authRedirectBase(apiGatewayReq)).toBe("https://abc123.execute-api.us-east-1.amazonaws.com/app");
    }
  });
});
