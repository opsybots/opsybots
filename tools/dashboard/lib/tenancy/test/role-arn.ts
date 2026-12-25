// SPDX-License-Identifier: Apache-2.0
/**
 * The IAM role ARN behind an assumed-role session, for the DSQL integration suite's grant block.
 *
 * `AWS IAM GRANT <db role> TO '<arn>'` maps a database role to an IAM ROLE ARN, but STS
 * GetCallerIdentity returns the SESSION ARN
 * (`arn:aws:sts::<account>:assumed-role/<role name>/<session name>`). The IAM form is rebuilt from
 * its parts. That is exact for a role without a path, which every role in the CI roles stack is:
 * a session ARN drops the path, so a role created with one could not be recovered this way.
 *
 * Anything that is not an assumed-role session (an IAM user's own credentials, say) is refused,
 * because the suite could not map its database roles to it.
 */
const ASSUMED_ROLE_ARN = /^arn:(aws[a-z-]*):sts::(\d{12}):assumed-role\/([\w+=,.@-]+)\/[\w+=,.@-]+$/;

export function roleArnFromCallerArn(callerArn: string): string {
  const m = ASSUMED_ROLE_ARN.exec(callerArn);
  if (!m) {
    throw new Error(
      `the DSQL integration suite must run as an assumed IAM role, because AWS IAM GRANT maps ` +
        `database roles to a role ARN; the caller is ${JSON.stringify(callerArn)}`,
    );
  }
  const [, partition, account, roleName] = m;
  return `arn:${partition}:iam::${account}:role/${roleName}`;
}
