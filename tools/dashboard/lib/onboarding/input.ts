// SPDX-License-Identifier: Apache-2.0
import { z } from "zod";
import { SUPPORTED_HOME_REGIONS } from "./launch-url";
import { ONBOARDING_AGENTS } from "./agents";
import { DEFAULT_ORG_CONTEXT } from "@/lib/org-context";
import { ConnectionName } from "@/lib/tenancy/connection-name";

const REGIONS = [...SUPPORTED_HOME_REGIONS] as [string, ...string[]];
const AGENT_IDS = ONBOARDING_AGENTS.map((a) => a.id) as [string, ...string[]];

export const OnboardingInput = z.object({
  accountId: z.string().regex(/^[0-9]{12}$/, "AWS account ID must be 12 digits"),
  label: ConnectionName,
  launchRegion: z.enum(REGIONS),
  scanRegions: z
    .string()
    .regex(/^[a-z0-9-]+(\s*,\s*[a-z0-9-]+)*$/, "Comma-separated AWS regions"),
  resourcePrefix: z
    .string()
    .regex(/^[a-z][a-z0-9-]{1,30}$/, "Lowercase, starts with a letter, 2–31 chars"),
  agents: z.array(z.enum(AGENT_IDS)).min(1, "Select at least one agent"),
  orgContext: z.string().default(DEFAULT_ORG_CONTEXT),
});
export type OnboardingInput = z.infer<typeof OnboardingInput>;
