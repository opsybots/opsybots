// SPDX-License-Identifier: Apache-2.0
/**
 * Row limits that keep set-based writes valid on Aurora DSQL (serverless roadmap Phase 0).
 *
 * DSQL rejects a transaction that modifies more than 3,000 rows, rows touched by foreign-key
 * cascades included, with `ERROR: transaction row limit exceeded` (SQLSTATE 54000). See
 * the serverless Phase 0 DSQL-ready code spec, section 5.3.
 */
export const DSQL_TX_ROW_LIMIT = 3000;

/** Rows written per statement by set-based writes that loop: the prunes and markSwept. */
export const WRITE_BATCH = 1000;
