// SPDX-License-Identifier: Apache-2.0
"use client";

import { useEffect, useState } from "react";
import { cn } from "@/lib/utils";

type Mode = "executive" | "technical";

export function ModeToggle({ variant = "sidebar" }: { variant?: "sidebar" | "bar" }) {
  const [mode, setMode] = useState<Mode>("executive");
  const isBar = variant === "bar";

  useEffect(() => {
    const current = document.documentElement.getAttribute("data-mode");
    setMode(current === "technical" ? "technical" : "executive");
  }, []);

  function apply(next: Mode) {
    setMode(next);
    document.documentElement.setAttribute("data-mode", next);
    try {
      localStorage.setItem("opsybots-mode", next);
    } catch {}
  }

  return (
    <div
      className={cn(
        "inline-flex rounded-lg border p-0.5 text-xs font-semibold",
        isBar ? "border-line bg-surface-2" : "w-full border-sidebar-line bg-sidebar",
      )}
    >
      {(["executive", "technical"] as Mode[]).map((m) => (
        <button
          key={m}
          type="button"
          onClick={() => apply(m)}
          aria-pressed={mode === m}
          className={cn(
            "flex-1 rounded-md px-2.5 py-1 capitalize",
            mode === m
              ? isBar
                ? "bg-accent text-accent-fg"
                : "bg-sidebar-active-bg text-sidebar-active-fg"
              : isBar
                ? "text-fg-muted hover:text-fg"
                : "text-sidebar-fg",
          )}
        >
          {m}
        </button>
      ))}
    </div>
  );
}
