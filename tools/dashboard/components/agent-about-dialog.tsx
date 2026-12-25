// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState } from "react";
import { Drawer } from "@/components/ui/drawer";
import { agentProfile, type AgentProfile } from "@/lib/agent-profiles";

const SECTIONS: { key: keyof AgentProfile; label: string }[] = [
  { key: "whatItDoes", label: "What it does" },
  { key: "whatItSolves", label: "What it solves" },
  { key: "howItWorks", label: "How it works" },
  { key: "boundaries", label: "Boundaries" },
];

export function AgentAboutDialog({
  agentId,
  displayName,
}: {
  agentId: string;
  displayName: string;
}) {
  const [open, setOpen] = useState(false);
  const profile = agentProfile(agentId);
  if (!profile) return null; // graceful fallback: no About button for an unmapped agent

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        className="rounded-lg border border-accent bg-surface px-3 py-2 text-xs font-semibold text-accent-text"
      >
        About
      </button>
      <Drawer open={open} title={`About ${displayName}`} onClose={() => setOpen(false)}>
        <div className="space-y-4">
          {SECTIONS.map(({ key, label }) => (
            <section key={key}>
              <h3 className="text-[0.6875rem] font-semibold uppercase tracking-wide text-accent-text">
                {label}
              </h3>
              <p className="mt-1 text-sm leading-relaxed text-fg-muted">{profile[key]}</p>
            </section>
          ))}
        </div>
      </Drawer>
    </>
  );
}
