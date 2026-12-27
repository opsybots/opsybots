// SPDX-License-Identifier: Apache-2.0
/** What both templates and every agent use when nobody describes the organization. It says nothing
 *  about compliance, so the weekly brief must read it as no context at all (`orgContextOf`). */
export const DEFAULT_ORG_CONTEXT = "an organization running on AWS";

/** The frameworks a reader is likely to name. Not every one there is: a missing name only costs that
 *  reader one optional sentence, while the agents are still given the whole description. */
const COMPLIANCE_FRAMEWORK =
  /\b(HIPAA|HITECH|HITRUST|PCI|SOC ?[123]|SOX|Sarbanes|GLBA|GDPR|CCPA|CPRA|FERPA|COPPA|FISMA|FedRAMP|StateRAMP|CMMC|CJIS|ITAR|NIST|ISO(?:\/IEC)?[ -]?\d+|CIS|FFIEC|NYDFS|NERC|DORA|NIS ?2|Cyber Essentials|IRAP|APRA|LGPD|PIPEDA|POPIA|FDA|GxP|FINRA)\b/i;

/** Whether a description names a compliance framework, which is what lets the brief mention one. */
export function namesComplianceFramework(text: string): boolean {
  return COMPLIANCE_FRAMEWORK.test(text);
}
