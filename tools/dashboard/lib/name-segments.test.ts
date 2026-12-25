// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { splitNames } from "./name-segments";

const styled = (text: string, names: string[]) =>
  splitNames(text, names).filter((s) => s.isName).map((s) => s.text);

describe("splitNames", () => {
  it.each([
    ["Set it on orders-db and reporting.", ["orders-db"], ["orders-db"]],
    ["Start with orders-db.", ["orders-db"], ["orders-db"]],
    ["Keep acme-1-backup, move acme-1.", ["acme-1"], ["acme-1"]],
    ["Delete old backups first.", ["backups"], []],
    ["Set retention on /aws/lambda/orders: 30 days.", ["/aws/lambda/orders"], ["/aws/lambda/orders"]],
    ["Remove jane@acme.com's key.", ["jane@acme.com"], ["jane@acme.com"]],
  ])("%s", (text, names, expected) => {
    expect(styled(text, names)).toEqual(expected);
    expect(splitNames(text, names).map((s) => s.text).join("")).toBe(text);
  });

  it("keeps a name that itself ends in punctuation", () => {
    expect(styled("Empty logs/ today.", ["logs/"])).toEqual(["logs/"]);
  });
});
