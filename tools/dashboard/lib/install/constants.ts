// SPDX-License-Identifier: Apache-2.0
/**
 * The customer edition's one organization (spec 4.4). A fixed, well-known id rather than a random
 * one, so concurrent bootstraps (a CloudFormation retry, two stack updates racing) collide on the
 * tenants primary key and exactly one insert wins. A read-then-insert would not be safe: under
 * DSQL's snapshot isolation two transactions can each see no tenant, and each insert one.
 *
 * A well-formed version 4 UUID, because tenants.id is a uuid column and Postgres raises on
 * anything else. Never change it: every row an install writes points at it.
 */
export const INSTALL_TENANT_ID = "00000000-0000-4000-8000-000000000001";
