// SPDX-License-Identifier: Apache-2.0
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PGlite } from "@electric-sql/pglite";
import {
  applyGrants,
  assertIamRoleArn,
  assertSafeIdentifier,
  grantRolesFromEnv,
  grantStatements,
  type GrantRoles,
} from "./app-role";
import { applyPostgresCompatible, type SqlExecutor } from "./migrations-compat";

const PROD: GrantRoles = {
  app: "opsybots_app",
  purge: "opsybots_purge",
  appIamRoleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-task",
};

describe("grantStatements", () => {
  it("is exactly the four statements, in order, for the public schema", () => {
    expect(grantStatements(PROD)).toEqual([
      "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO opsybots_app",
      "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO opsybots_app",
      "REVOKE UPDATE, DELETE ON public.audit_events FROM opsybots_app",
      "GRANT SELECT, DELETE ON public.audit_events TO opsybots_purge",
    ]);
  });

  it("issues nothing ON SCHEMA public, which DSQL rejects as a system entity, and no sequence grant", () => {
    for (const s of grantStatements(PROD)) {
      expect(s).not.toMatch(/ON SCHEMA public/);
      expect(s).not.toMatch(/SEQUENCE/);
    }
  });

  it("revokes UPDATE and DELETE on audit_events after both statements that grant them", () => {
    const stmts = grantStatements(PROD);
    const revokeAt = stmts.findIndex((s) => s.startsWith("REVOKE UPDATE, DELETE ON public.audit_events"));
    const blanketAt = stmts.findIndex((s) => s.startsWith("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES"));
    const defaultsAt = stmts.findIndex((s) => s.startsWith("ALTER DEFAULT PRIVILEGES"));
    expect(revokeAt).toBeGreaterThan(blanketAt);
    expect(revokeAt).toBeGreaterThan(defaultsAt);
  });

  it("grants the purge role SELECT and DELETE on audit_events and nothing else", () => {
    const purge = grantStatements(PROD).filter((s) => s.endsWith("TO opsybots_purge"));
    expect(purge).toEqual(["GRANT SELECT, DELETE ON public.audit_events TO opsybots_purge"]);
  });

  it("targets another schema, granting USAGE there first", () => {
    expect(grantStatements({ app: "ci_app", purge: "ci_purge", appIamRoleArn: null, schema: "ci" })).toEqual([
      "GRANT USAGE ON SCHEMA ci TO ci_app, ci_purge",
      "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA ci TO ci_app",
      "ALTER DEFAULT PRIVILEGES IN SCHEMA ci GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ci_app",
      "REVOKE UPDATE, DELETE ON ci.audit_events FROM ci_app",
      "GRANT SELECT, DELETE ON ci.audit_events TO ci_purge",
    ]);
  });

  it("refuses the same role for app and purge", () => {
    expect(() => grantStatements({ ...PROD, purge: "opsybots_app" })).toThrow(/must differ/);
  });

  it.each<[string, Partial<GrantRoles>]>([
    ["app", { app: "admin" }],
    ["purge", { purge: "admin" }],
  ])("refuses the table owner as the %s role, whose revoke would be a no-op", (_slot, override) => {
    expect(() => grantStatements({ ...PROD, ...override })).toThrow(/may be admin, which owns every table/);
  });

  it.each([
    ["injection", 'opsybots_app"; DROP TABLE tenants; --'],
    ["semicolon", "opsybots_app; DROP TABLE tenants"],
    ["uppercase", "Opsybots_app"],
    ["leading digit", "1app"],
    ["hyphen", "opsybots-app"],
    ["empty", ""],
    ["space", "opsybots app"],
  ])("rejects an unsafe name (%s) as a role or a schema", (_label, bad) => {
    expect(() => assertSafeIdentifier(bad)).toThrow(/unsafe identifier/);
    expect(() => grantStatements({ ...PROD, app: bad })).toThrow(/unsafe identifier/);
    expect(() => grantStatements({ ...PROD, schema: bad })).toThrow(/unsafe identifier/);
  });
});

describe("assertIamRoleArn", () => {
  it("accepts a role ARN, path included", () => {
    expect(assertIamRoleArn(PROD.appIamRoleArn!)).toBe(PROD.appIamRoleArn);
    expect(assertIamRoleArn("arn:aws:iam::123456789012:role/service-role/x")).toContain("service-role");
  });

  it.each([
    ["a quote", "arn:aws:iam::111122223333:role/x'; DROP TABLE tenants; --"],
    ["a user ARN", "arn:aws:iam::111122223333:user/ci"],
    ["a short account", "arn:aws:iam::1111:role/x"],
  ])("rejects %s", (_label, bad) => {
    expect(() => assertIamRoleArn(bad)).toThrow(/not an IAM role ARN/);
  });
});

describe("grantRolesFromEnv", () => {
  it("defaults to the production role names with no IAM mapping for local Postgres", () => {
    expect(grantRolesFromEnv({} as NodeJS.ProcessEnv)).toEqual({
      app: "opsybots_app",
      purge: "opsybots_purge",
      appIamRoleArn: null,
    });
  });

  it("reads the three variables", () => {
    const env = {
      DSQL_ENDPOINT: "abc.dsql.us-east-1.on.aws",
      DATABASE_APP_ROLE: "a_app",
      DATABASE_PURGE_ROLE: "a_purge",
      DATABASE_APP_IAM_ROLE_ARN: PROD.appIamRoleArn!,
    } as unknown as NodeJS.ProcessEnv;
    expect(grantRolesFromEnv(env)).toEqual({ app: "a_app", purge: "a_purge", appIamRoleArn: PROD.appIamRoleArn });
  });

  it("throws on DSQL without the IAM role ARN, rather than leaving the roles unmapped", () => {
    const env = { DSQL_ENDPOINT: "abc.dsql.us-east-1.on.aws" } as unknown as NodeJS.ProcessEnv;
    expect(() => grantRolesFromEnv(env)).toThrow(/DATABASE_APP_IAM_ROLE_ARN is not set/);
  });
});

/** Records every statement; answers pg_roles and sys.iam_pg_role_mappings from settable lists. */
function fakeExecutor(opts: { roles?: string[]; mapped?: string[] } = {}) {
  const calls: Array<{ sql: string; params?: unknown[] }> = [];
  const client: SqlExecutor = {
    async query(sql, params) {
      calls.push({ sql, params });
      if (sql.includes("pg_roles")) {
        return { rows: (opts.roles ?? []).includes(String(params?.[0])) ? [{ ok: 1 }] : [] };
      }
      if (sql.includes("sys.iam_pg_role_mappings")) {
        return { rows: (opts.mapped ?? []).includes(String(params?.[0])) ? [{ ok: 1 }] : [] };
      }
      return { rows: [] };
    },
  };
  return { client, calls, sql: () => calls.map((c) => c.sql) };
}

describe("applyGrants decision logic", () => {
  it("creates missing roles WITH LOGIN, then runs the grant block", async () => {
    const f = fakeExecutor();
    await applyGrants(f.client, { ...PROD, appIamRoleArn: null });
    const issued = f.sql().filter((s) => !s.startsWith("SELECT"));
    expect(issued).toEqual([
      "CREATE ROLE opsybots_app WITH LOGIN",
      "CREATE ROLE opsybots_purge WITH LOGIN",
      ...grantStatements(PROD),
    ]);
  });

  it("creates no role that already exists", async () => {
    const f = fakeExecutor({ roles: ["opsybots_app", "opsybots_purge"] });
    await applyGrants(f.client, { ...PROD, appIamRoleArn: null });
    expect(f.sql().some((s) => s.startsWith("CREATE ROLE"))).toBe(false);
  });

  it("never reads sys.iam_pg_role_mappings or issues AWS IAM GRANT when the ARN is null", async () => {
    const f = fakeExecutor();
    await applyGrants(f.client, { ...PROD, appIamRoleArn: null });
    expect(f.sql().some((s) => s.includes("sys.iam_pg_role_mappings") || s.startsWith("AWS IAM"))).toBe(false);
  });

  it("maps both roles to the ARN when neither mapping exists", async () => {
    const f = fakeExecutor({ roles: ["opsybots_app", "opsybots_purge"] });
    await applyGrants(f.client, PROD);
    expect(f.sql().filter((s) => s.startsWith("AWS IAM GRANT"))).toEqual([
      `AWS IAM GRANT opsybots_app TO '${PROD.appIamRoleArn}'`,
      `AWS IAM GRANT opsybots_purge TO '${PROD.appIamRoleArn}'`,
    ]);
  });

  it("maps only the role whose mapping is missing, so a redeploy grants nothing twice", async () => {
    const f = fakeExecutor({ roles: ["opsybots_app", "opsybots_purge"], mapped: ["opsybots_app"] });
    await applyGrants(f.client, PROD);
    expect(f.sql().filter((s) => s.startsWith("AWS IAM GRANT"))).toEqual([
      `AWS IAM GRANT opsybots_purge TO '${PROD.appIamRoleArn}'`,
    ]);
  });

  it("issues the IAM grants after the grant block", async () => {
    const f = fakeExecutor();
    await applyGrants(f.client, PROD);
    const lastGrant = f.sql().lastIndexOf(grantStatements(PROD).at(-1)!);
    const firstIam = f.sql().findIndex((s) => s.startsWith("AWS IAM GRANT"));
    expect(firstIam).toBeGreaterThan(lastGrant);
  });

  it("passes role names and the ARN to both lookups as bind parameters", async () => {
    const f = fakeExecutor();
    await applyGrants(f.client, PROD);
    for (const c of f.calls.filter((x) => x.sql.startsWith("SELECT"))) {
      expect(c.sql).not.toContain("opsybots_");
      expect(c.sql).not.toContain("arn:aws");
    }
    expect(f.calls.find((c) => c.sql.includes("sys.iam_pg_role_mappings"))!.params).toEqual([
      "opsybots_app",
      PROD.appIamRoleArn,
    ]);
  });

  it("validates everything before the first statement, so a bad ARN changes nothing", async () => {
    const f = fakeExecutor();
    await expect(applyGrants(f.client, { ...PROD, appIamRoleArn: "arn:aws:iam::1:role/x'" })).rejects.toThrow(
      /not an IAM role ARN/,
    );
    expect(f.calls).toEqual([]);
  });
});

describe("applyGrants on Postgres (PGlite, appIamRoleArn null)", () => {
  let pg: PGlite;
  const LOCAL: GrantRoles = { app: "opsybots_app", purge: "opsybots_purge", appIamRoleArn: null };

  beforeAll(async () => {
    pg = new PGlite();
    await applyPostgresCompatible(pg, "drizzle");
    await applyGrants(pg, LOCAL);
    // Twice, as consecutive deploys would: nothing in the block may fail on a second run.
    await applyGrants(pg, LOCAL);
    await pg.query("INSERT INTO tenants (name) VALUES ('t')");
    await pg.query(
      "INSERT INTO audit_events (actor_email, action, outcome) VALUES ('a@example.com', 'x', 'success')",
    );
  }, 60_000);

  afterAll(async () => {
    await pg.close();
  });

  async function as<T>(role: string, fn: () => Promise<T>): Promise<T> {
    await pg.query(`SET ROLE ${role}`);
    try {
      return await fn();
    } finally {
      await pg.query("RESET ROLE");
    }
  }

  it("lets the app role read and write tenants and append audit rows", async () => {
    await as("opsybots_app", async () => {
      await pg.query("INSERT INTO tenants (name) VALUES ('by-app')");
      await pg.query("UPDATE tenants SET name = 'renamed' WHERE name = 'by-app'");
      await pg.query(
        "INSERT INTO audit_events (actor_email, action, outcome) VALUES ('b@example.com', 'y', 'success')",
      );
      const { rows } = await pg.query("SELECT count(*)::int AS n FROM audit_events");
      expect(rows).toEqual([{ n: 2 }]);
    });
  });

  it("denies the app role UPDATE and DELETE on audit_events", async () => {
    await as("opsybots_app", async () => {
      await expect(pg.query("UPDATE audit_events SET outcome = 'failure'")).rejects.toMatchObject({ code: "42501" });
      await expect(pg.query("DELETE FROM audit_events")).rejects.toMatchObject({ code: "42501" });
    });
  });

  it("denies the app role DDL", async () => {
    await as("opsybots_app", async () => {
      await expect(pg.query("CREATE TABLE public.app_made (id int)")).rejects.toMatchObject({ code: "42501" });
    });
  });

  it("lets the purge role delete audit rows and nothing else", async () => {
    await as("opsybots_purge", async () => {
      await expect(pg.query("SELECT 1 FROM tenants")).rejects.toMatchObject({ code: "42501" });
      await expect(pg.query("DELETE FROM tenants")).rejects.toMatchObject({ code: "42501" });
      const { rows } = await pg.query("DELETE FROM audit_events RETURNING id");
      expect(rows.length).toBeGreaterThan(0);
    });
  });

  it("covers a table created after the grants, through the default privileges", async () => {
    await pg.query("CREATE TABLE public.created_later (id int PRIMARY KEY)");
    await as("opsybots_app", async () => {
      await pg.query("INSERT INTO public.created_later (id) VALUES (1)");
    });
  });
});
