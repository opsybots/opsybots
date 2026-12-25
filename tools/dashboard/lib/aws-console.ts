// SPDX-License-Identifier: Apache-2.0
// Deep links from an affected resource to that resource in the customer's AWS console. Pure leaf.
//
// ALLOWLIST ONLY, and everything not on it returns null so the caller renders plain text. There is
// deliberately no fallback to a service home page: a link that looks like it lands on the resource
// and does not is worse than no link, on a page whose job is telling a customer where a problem is.
//
// Keyed on the documented `aws:service:resource` shape (schema.py). A type in any other shape
// returns null rather than being coerced: the demo fixtures emitted `ec2:instance` for a long
// time, and accepting that here would have hidden the drift instead of surfacing it.
//
// Checked against the live AWS console on 2026-09-09: the
// three patterns carrying real doubt (rds:db's `;is-cluster=false`, dynamodb's `dynamodbv2` host,
// and iam's `#/users/{id}` rather than `#/users/details/{id}`) each landed on the named resource's
// own page. The other five are the well-known EC2/S3/Lambda routes.
//
// Re-verify when adding an entry: a link that lands on a service LIST page instead of the resource
// is a miss, and a report of one is a bug in this table, not in the caller.

import { isAwsRegion } from "@/lib/aws-region";

/** Types whose console URL needs the region and the id and nothing else. */
type Builder = (id: string, region: string) => string;

const REGIONAL: Record<string, Builder> = {
  "aws:ec2:instance": (id, r) =>
    `https://${r}.console.aws.amazon.com/ec2/home?region=${r}#InstanceDetails:instanceId=${encodeURIComponent(id)}`,
  "aws:ec2:volume": (id, r) =>
    `https://${r}.console.aws.amazon.com/ec2/home?region=${r}#VolumeDetails:volumeId=${encodeURIComponent(id)}`,
  // The scanner's type says "rule" but its resource_ids are GROUP ids (security-scanner's
  // network.py builds them from sg["GroupId"]), so the security group page is the right target.
  "aws:ec2:security-group-rule": (id, r) =>
    `https://${r}.console.aws.amazon.com/ec2/home?region=${r}#SecurityGroup:groupId=${encodeURIComponent(id)}`,
  "aws:lambda:function": (id, r) =>
    `https://${r}.console.aws.amazon.com/lambda/home?region=${r}#/functions/${encodeURIComponent(id)}`,
  "aws:rds:db": (id, r) =>
    `https://${r}.console.aws.amazon.com/rds/home?region=${r}#database:id=${encodeURIComponent(id)};is-cluster=false`,
  "aws:dynamodb:table": (id, r) =>
    `https://${r}.console.aws.amazon.com/dynamodbv2/home?region=${r}#table?name=${encodeURIComponent(id)}`,
  // S3's console lives at its own host rather than a regional one, but still takes the region.
  "aws:s3:bucket": (id, r) =>
    `https://s3.console.aws.amazon.com/s3/buckets/${encodeURIComponent(id)}?region=${r}`,
};

/** IAM is global: its console is always the us-east-1 host and takes no region. */
const GLOBAL: Record<string, (id: string) => string> = {
  "aws:iam:user": (id) =>
    `https://us-east-1.console.aws.amazon.com/iam/home#/users/${encodeURIComponent(id)}`,
  "aws:iam:role": (id) =>
    `https://us-east-1.console.aws.amazon.com/iam/home#/roles/${encodeURIComponent(id)}`,
};

/**
 * Deliberately NOT covered, so nobody adds them without solving the reason:
 *
 * - `aws:ecr:repository` needs the ACCOUNT ID in its path, which a finding row does not carry.
 * - `aws:elasticloadbalancingv2:loadbalancer` needs the full ARN, and the ids are names.
 * - `aws:ecs:service` needs the CLUSTER name alongside the service name.
 * - `aws:logs:log-group` needs CloudWatch's custom double escape ("/" becomes "$252F"), which is
 *   easy to get subtly wrong and would open a different log group, or none.
 * - `aws:elasticache:cluster` has a different path per engine (redis vs memcached).
 * - Every `*:coverage` and `*:utilization` type is a METRIC, not a resource. There is nothing to
 *   open.
 */
export function consoleUrlFor(type: string, id: string, region: string | null): string | null {
  if (!id) return null;
  // The type comes from the finding too. Object.hasOwn, because "constructor" is a name every object has.
  if (Object.hasOwn(GLOBAL, type)) return GLOBAL[type]!(id);
  if (!Object.hasOwn(REGIONAL, type)) return null;
  // A regional resource with no region cannot be addressed. Guessing one would send the reader to
  // an empty console page in the wrong place.
  // It comes from the finding, and it becomes the link's host, so it has to be a region.
  if (!region || !isAwsRegion(region)) return null;
  return REGIONAL[type]!(id, region);
}
