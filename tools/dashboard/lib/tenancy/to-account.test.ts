// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { rowToAccount, type ConnectedAccountRow } from "./to-account";

const row: ConnectedAccountRow = {
  id: "id-1",
  tenantId: "t-1",
  accountId: "111122223333",
  label: "Prod",
  roleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
  externalIdCipher: Buffer.from("ignored"),
  region: "us-east-1",
  resourcePrefix: "opsybots",
  bucket: null,
  enabledAgents: null,
  stackName: null,
  managedByStack: null,
  status: "active",
  lastSweptAt: null,
  createdAt: new Date(),
  updatedAt: new Date(),
};

describe("rowToAccount", () => {
  it("maps a row + decrypted ExternalId to the Account shape", () => {
    const acc = rowToAccount(row, "the-secret");
    expect(acc).toEqual({
      accountId: "111122223333",
      label: "Prod",
      roleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
      externalId: "the-secret",
      region: "us-east-1",
      resourcePrefix: "opsybots",
      bucket: undefined,
      stackName: null,
      managedByStack: null,
    });
  });

  it("passes through an explicit bucket override", () => {
    const acc = rowToAccount({ ...row, bucket: "custom-bucket" }, "s");
    expect(acc.bucket).toBe("custom-bucket");
  });

  /** So the footprint page's stack gate can tell "no stack governs this account" apart from
   *  "not found"; see NO_STACK_REASON in lib/footprint/reconcile.ts. */
  it("carries the stack name through to the Account", () => {
    const acc = rowToAccount({ ...row, stackName: "opsybots-onboarding" }, "s");
    expect(acc.stackName).toBe("opsybots-onboarding");
  });
});
