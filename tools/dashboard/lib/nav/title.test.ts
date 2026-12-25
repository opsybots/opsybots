// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { titleForPath } from "./title";

describe("titleForPath", () => {
  it("names the Best Practices page", () => {
    expect(titleForPath("/practices")).toBe("Best Practices");
  });

  it("names the reports index", () => {
    expect(titleForPath("/reports")).toBe("Reports");
  });

  /** A single week's report is still Reports: the date is in the page, not the chrome. */
  it("names a single weekly report", () => {
    expect(titleForPath("/reports/2026-06-15")).toBe("Reports");
  });

  it("leaves the routes it already resolved alone", () => {
    expect(titleForPath("/")).toBe("Overview");
    expect(titleForPath("/findings")).toBe("Findings");
    expect(titleForPath("/agents")).toBe("Fleet");
    expect(titleForPath("/accounts")).toBe("AWS Connections");
    expect(titleForPath("/accounts/connect")).toBe("Connect account");
    expect(titleForPath("/settings")).toBe("Settings");
  });

  it("names Settings, Updates, rather than falling back to the product name", () => {
    expect(titleForPath("/settings/updates")).toBe("Updates");
  });

  it("falls back to the product name for an unmapped route", () => {
    expect(titleForPath("/some/unmapped/route")).toBe("OpsyBots");
  });

  // /support had no branch, so the top bar read "OpsyBots" there while the rail said
  // "Help & requests". Renaming the rail to "Help" is what made that visible; all three
  // surfaces that name this destination (rail, settings card, top bar) now agree.
  it("names the support page Help, matching the rail", () => {
    expect(titleForPath("/support")).toBe("Help");
  });

  it("names the footprint page rather than falling through to the accounts list", () => {
    expect(titleForPath("/accounts/123456789012/footprint")).toBe("Account footprint");
    // The branch must sit above the /accounts catch-all, so guard the ordering.
    expect(titleForPath("/accounts/123456789012")).toBe("AWS Connections");
  });
});

describe("titleForPath, fleet", () => {
  it("names the Fleet page", () => {
    expect(titleForPath("/fleet")).toBe("Fleet");
  });

  /** One name for one location: the rail, the top bar and this all say Fleet. The breadcrumb
   *  still names the agent, which is the level below, not a third name for the same place. */
  it("titles agent detail Fleet, the section it belongs to", () => {
    expect(titleForPath("/agents/cost-watchdog")).toBe("Fleet");
    expect(titleForPath("/agents/cost-watchdog/runs/01H")).toBe("Run");
  });

  /** /schedule redirects into /fleet, so it resolves through the same branch, not its own. */
  it("titles the retired schedule route Fleet", () => {
    expect(titleForPath("/schedule")).toBe("Fleet");
  });
});
