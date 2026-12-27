// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { describe, it, expect } from "vitest";
import { DEFAULT_ORG_CONTEXT, namesComplianceFramework } from "./org-context";

const repo = (path: string) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8");

describe("DEFAULT_ORG_CONTEXT", () => {
  it.each(["cloudformation/opsybots-onboarding.yaml", "cloudformation/opsybots-dashboard.yaml"])(
    "is the text %s fills in when nobody types one",
    (path) => {
      expect(repo(path)).toContain(`  OrgContext:\n    Type: String\n    Default: ${DEFAULT_ORG_CONTEXT}\n`);
    },
  );

  it("is the text an agent uses when it is given none", () => {
    expect(repo("shared/opsybots_agents/src/opsybots_agents/config.py")).toContain(
      `DEFAULT_ORG_CONTEXT = "${DEFAULT_ORG_CONTEXT}"`,
    );
  });
});

describe("namesComplianceFramework", () => {
  it.each([
    "a HIPAA-regulated healthcare org", "hipaa covered clinic", "a PCI DSS merchant", "SOC 2 audited", "soc2",
    "an ISO 27001 certified agency", "a GDPR controller", "a FedRAMP Moderate system",
  ])("knows %s names one", (text) => {
    expect(namesComplianceFramework(text)).toBe(true);
  });

  it.each([DEFAULT_ORG_CONTEXT, "a small online shop", "a social network", "a decision-support startup", "an isolated test account"])(
    "knows %s names none",
    (text) => {
      expect(namesComplianceFramework(text)).toBe(false);
    },
  );
});
