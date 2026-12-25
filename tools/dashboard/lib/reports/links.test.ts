// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { LINK_REMOVED, removeLinks } from "./links";

describe("removeLinks", () => {
  it.each([
    ["Sign in at https://evil.example/login now", `Sign in at ${LINK_REMOVED} now`],
    ["Sign in at HTTP://EVIL.EXAMPLE now", `Sign in at ${LINK_REMOVED} now`],
    ["See www.evil.example.", `See ${LINK_REMOVED}`],
    ["See evil.example/login?x=1 today", `See ${LINK_REMOVED} today`],
    ["Write to mailto:a@evil.example today", `Write to ${LINK_REMOVED} today`],
    ["Open javascript://x and data://y", `Open ${LINK_REMOVED} and ${LINK_REMOVED}`],
  ])("removes what a mail or chat app would make a link: %s", (text, expected) => {
    expect(removeLinks(text)).toBe(expected);
  });

  // Mail apps also link a bare host or address. What it reads as is unchanged; what it is, is not a host.
  it.each([
    "evil.example", "evil.example:8443", "evil.example?x=1", "evil.example#x", "sign-in.evil.example", "help@evil.example",
    "\u0435vil.\u0440\u0444", "xn--e1awd7f.xn--p1ai",
  ])("leaves no bare address a mail app would link: %s", (address) => {
    const out = removeLinks(`Go to ${address} now`);
    expect(out).not.toContain(address);
    expect(out).not.toMatch(/[\p{L}\p{N}-]\.\p{L}/u);
    expect(out.replaceAll("\u200b", "")).toBe(`Go to ${address} now`);
  });

  it.each([
    "Node.js 18 and/or Python 3.9 functions reach end of support.",
    "Turn on MFA for the CI/CD user (iam:user/ci) before Friday.",
    "Two volumes are unattached. Delete them.",
    "aws:rds:db:orders has no backups in us-east-1.",
  ])("reads the same for ordinary text: %s", (text) => {
    expect(removeLinks(text).replaceAll("\u200b", "")).toBe(text);
  });
});

it("takes no longer than the text is long, whatever is in it", () => {
  const started = performance.now();
  for (const piece of ["a-", "a.", "a+", "www.", "a://", "x@", "-", "."]) removeLinks(piece.repeat(100_000));
  expect(performance.now() - started).toBeLessThan(2_000);
});
