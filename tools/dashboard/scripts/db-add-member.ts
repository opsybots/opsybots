// SPDX-License-Identifier: Apache-2.0
import "dotenv/config";
import {
  CognitoIdentityProviderClient,
  AdminCreateUserCommand,
  AdminGetUserCommand,
  UsernameExistsException,
} from "@aws-sdk/client-cognito-identity-provider";
import { users, tenants } from "@/lib/tenancy/schema";
import { ROLES, type Role } from "@/lib/auth/roles";
import { openAdminDb } from "@/lib/tenancy/admin-db";
import { makeMembershipsRepo } from "@/lib/tenancy/memberships-repo";

// Usage: pnpm db:add-member --email you@x.com --role admin [--tenant <id>] [--name "You"]
// Writes to DSQL as admin whenever DSQL_ENDPOINT is set (lib/tenancy/admin-db.ts): a membership
// written anywhere else is one the app never reads, so the new member signs in to "no access".
// Run it from tools/dashboard with pnpm, with DSQL_ENDPOINT, COGNITO_REGION and
// COGNITO_USER_POOL_ID set in the shell and AWS credentials for the install's account. The
// dotenv import above fills any variable the shell left unset from tools/dashboard/.env, so also
// set DOTENV_CONFIG_PATH=/dev/null, or a local .env can supply production values.
function arg(argv: readonly string[], name: string): string | undefined {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : undefined;
}

export async function main(argv: readonly string[], env: NodeJS.ProcessEnv): Promise<void> {
  const email = arg(argv, "email");
  const role = (arg(argv, "role") ?? "viewer") as Role;
  const name = arg(argv, "name") ?? null;
  let tenantId = arg(argv, "tenant");
  if (!email) throw new Error("--email is required");
  if (!ROLES.includes(role)) throw new Error(`--role must be one of ${ROLES.join(", ")}`);

  const region = env.COGNITO_REGION;
  const poolId = env.COGNITO_USER_POOL_ID;
  if (!region || !poolId) {
    throw new Error("COGNITO_REGION and COGNITO_USER_POOL_ID are required");
  }
  // Before the Cognito user is created, so a missing database variable fails first. Opening
  // connects nothing until the first query.
  const { db, close } = openAdminDb(env);

  const cognito = new CognitoIdentityProviderClient({ region });
  try {
    await cognito.send(
      new AdminCreateUserCommand({
        UserPoolId: poolId,
        Username: email,
        UserAttributes: [
          { Name: "email", Value: email },
          { Name: "email_verified", Value: "true" },
        ],
        DesiredDeliveryMediums: ["EMAIL"],
      }),
    );
    console.log(`✓ created Cognito user ${email}`);
  } catch (e) {
    if (e instanceof UsernameExistsException) console.log(`• Cognito user ${email} already exists`);
    else throw e;
  }
  const got = await cognito.send(new AdminGetUserCommand({ UserPoolId: poolId, Username: email }));
  const sub = got.UserAttributes?.find((a) => a.Name === "sub")?.Value;
  if (!sub) throw new Error("could not read the Cognito sub");

  if (!tenantId) {
    const rows = await db.select().from(tenants);
    if (rows.length !== 1) throw new Error("pass --tenant <id> (found != 1 tenant)");
    tenantId = rows[0]!.id;
  }

  const [u] = await db
    .insert(users)
    .values({ cognitoSub: sub, email, name })
    .onConflictDoUpdate({ target: users.cognitoSub, set: { email, name } })
    .returning();

  // Deliberately uncapped: an install has no limit on members.
  //
  // Goes through the repo's `add()` rather than a hand-rolled upsert:
  // this script can re-run against an EMAIL that already has a membership, which hits `add()`'s
  // onConflictDoUpdate branch and can promote an existing (possibly scoped) member to admin.
  // `add()` clears `scoped` and its grants on that promotion, the same D2 guarantee `writeRole`
  // gives the direct-edit path; hand-rolling the upsert here again would reopen exactly the gap
  // that method exists to close.
  await makeMembershipsRepo({ db }).add(u!.id, tenantId, role);

  console.log(`✓ ${email} is ${role} on tenant ${tenantId}`);

  await close();
}

// With or without .ts: tsx runs an extensionless path too, and a guard that missed it would exit 0
// having done nothing.
const isMain = /(^|[\\/])db-add-member(\.ts)?$/.test(process.argv[1] ?? "");
if (isMain) {
  main(process.argv, process.env).catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
