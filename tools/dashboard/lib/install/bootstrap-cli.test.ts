// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { BOOTSTRAP_USAGE, describeInstall, parseBootstrapArgs } from "./bootstrap-cli";
import { INSTALL_TENANT_ID } from "./constants";

const created = {
  userId: "u-1",
  membershipId: "m-1",
  loginCreated: true,
  membershipCreated: true,
  previousRole: null,
};

describe("parseBootstrapArgs", () => {
  it("reads both flags, keeping spaces in the organization name", () => {
    expect(parseBootstrapArgs(["--org", "Acme Corp", "--admin-email", "owner@example.com"])).toEqual({
      organizationName: "Acme Corp",
      adminEmail: "owner@example.com",
    });
  });

  it("throws the usage line when a flag is missing or has no value", () => {
    expect(() => parseBootstrapArgs(["--org", "Acme"])).toThrow(BOOTSTRAP_USAGE);
    expect(() => parseBootstrapArgs(["--org", "--admin-email", "owner@example.com"])).toThrow(BOOTSTRAP_USAGE);
    expect(() => parseBootstrapArgs(["--org", "Acme", "--admin-email"])).toThrow(BOOTSTRAP_USAGE);
  });
});

describe("describeInstall", () => {
  it("says what a fresh install created", () => {
    expect(
      describeInstall({ tenantCreated: true, admin: created }, " Owner@Example.com "),
    ).toEqual([
      `✓ Created the organization (tenant ${INSTALL_TENANT_ID}).`,
      "✓ Created a Cognito login for owner@example.com. Cognito emailed them a temporary password.",
      "✓ owner@example.com is now an admin.",
    ]);
  });

  it("says a repeat run found everything in place", () => {
    const admin = { ...created, loginCreated: false, membershipCreated: false, previousRole: "admin" as const };
    expect(describeInstall({ tenantCreated: false, admin }, "owner@example.com")).toEqual([
      "• The organization already exists. Its name was left as it is.",
      "• owner@example.com already has a Cognito login. No email was sent.",
      "• owner@example.com is already an admin.",
    ]);
  });

  it("names a promotion", () => {
    const admin = { ...created, loginCreated: false, membershipCreated: false, previousRole: "viewer" as const };
    expect(describeInstall({ tenantCreated: false, admin }, "owner@example.com")[2]).toBe(
      "✓ Promoted owner@example.com from viewer to admin.",
    );
  });
});
