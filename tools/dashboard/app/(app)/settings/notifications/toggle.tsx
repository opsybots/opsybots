// SPDX-License-Identifier: Apache-2.0
"use client";
import { useState, useTransition } from "react";
import { setMyWeeklyEmail } from "./actions";

export function WeeklyEmailToggle({ initial }: { initial: boolean }) {
  const [on, setOn] = useState(initial);
  const [pending, start] = useTransition();
  return (
    <label className="flex items-center gap-3 rounded-xl border border-line bg-surface p-4">
      <input
        type="checkbox"
        checked={on}
        disabled={pending}
        onChange={(e) => {
          const next = e.target.checked;
          setOn(next);
          start(async () => {
            try {
              const r = await setMyWeeklyEmail(next);
              if (!r.ok) setOn(!next);
            } catch {
              setOn(!next);
            }
          });
        }}
      />
      <span className="text-sm text-fg">Email me the weekly report brief</span>
    </label>
  );
}
