// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { makeTestDb } from "./test/db";
import { installedLicenses } from "./schema";

const ROW = { id: "lic_01K6ZQ8J3T0V4W2XK9M5N7P8R1", text: "armoured text", source: "stack" as const };

describe("installed_licenses (customer-edition license spec 4.4)", () => {
  it("keys rows by license id, so a second insert of the same id writes nothing", async () => {
    const db = await makeTestDb();
    const insert = () =>
      db
        .insert(installedLicenses)
        .values(ROW)
        .onConflictDoNothing({ target: installedLicenses.id })
        .returning({ id: installedLicenses.id });
    expect(await insert()).toHaveLength(1);
    expect(await insert()).toHaveLength(0);
  });

  it("accepts each source the install knows: settings, stack and checkin", async () => {
    const db = await makeTestDb();
    for (const source of ["settings", "stack", "checkin"] as const) {
      await db.insert(installedLicenses).values({ ...ROW, id: `lic_${source}`, source });
    }
    const rows = await db.select({ source: installedLicenses.source }).from(installedLicenses);
    expect(rows.map((r) => r.source).sort()).toEqual(["checkin", "settings", "stack"]);
  });

  it("refuses a source other than settings, stack or checkin", async () => {
    const db = await makeTestDb();
    await expect(
      db.insert(installedLicenses).values({ ...ROW, source: "email" as unknown as "stack" }),
    ).rejects.toThrow();
  });

  it("stamps installed_at and allows a null installed_by", async () => {
    const db = await makeTestDb();
    await db.insert(installedLicenses).values(ROW);
    const [row] = await db.select().from(installedLicenses);
    expect(row!.installedBy).toBeNull();
    expect(row!.installedAt).toBeInstanceOf(Date);
  });
});
