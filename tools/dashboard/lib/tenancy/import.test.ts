// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { accountToInput } from "./import";
import { parseAccounts } from "@/lib/multiaccount/registry";

describe("accountToInput", () => {
  it("maps a parsed OPSYBOTS_ACCOUNTS entry to a repo AccountInput", () => {
    const [acc] = parseAccounts(
      JSON.stringify([
        {
          accountId: "111122223333",
          label: "Prod",
          roleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
          externalId: "secret-123",
          region: "us-east-1",
          resourcePrefix: "opsybots",
        },
      ]),
    );
    expect(accountToInput(acc!)).toEqual({
      accountId: "111122223333",
      label: "Prod",
      roleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
      externalId: "secret-123",
      region: "us-east-1",
      resourcePrefix: "opsybots",
      bucket: undefined,
    });
  });
});
