// SPDX-License-Identifier: Apache-2.0
/**
 * Collapses CR, LF, and other C0 control characters to a single space so a customer-controlled
 * value that reaches a mail subject line cannot inject a header break.
 *
 * A run collapses to ONE space rather than being deleted, so "Acme\r\nCorp" reads "Acme Corp"
 * rather than "AcmeCorp". That is deliberate: the point is to keep the name readable while making
 * the break unrepresentable.
 *
 * SES v2's `Content.Simple` treats the subject as a JSON string field, with AWS building the MIME
 * message itself, so classic raw-message header injection should not apply. Stripping control
 * characters removes the question at low cost.
 *
 * WHY EVERY SUBJECT BUILDER SHOULD USE IT. The values that reach these lines are
 * attacker-plantable: `tenants.name` and `connected_accounts.label` are both set by a workspace
 * admin, and both are validated only by `z.string().trim().min(1).max(100)`
 * (`workspace-name.ts`, `connection-name.ts`), whose `.trim()` strips leading and trailing
 * whitespace only. An embedded CRLF passes both rules untouched.
 *
 * Sanitizing at the source rule instead was considered and not done: a rule change cannot reach the values already stored, and it would turn a paste
 * containing a tab into a form error on the rename and connect forms.
 */
export function sanitizeForSubject(s: string): string {
  return s.replace(/[\x00-\x1F\x7F]+/g, " ");
}
