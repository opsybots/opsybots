// SPDX-License-Identifier: Apache-2.0
"use client";

import { useEffect, useRef, useState } from "react";

export type CopyState = "idle" | "copied" | "refused";

export async function copyText(text: string, report: (s: CopyState) => void): Promise<void> {
  try {
    // navigator.clipboard is undefined on plain http or when policy blocks it, which throws here
    // and reads as a refusal like any other.
    await navigator.clipboard.writeText(text);
  } catch {
    report("refused");
    return;
  }
  report("copied");
}

const COPIED_MS = 2000;

/**
 * "Copied" goes back after two seconds, or two open rows would both go on saying it while the
 * clipboard holds only one. A refusal stays, because the text still has to be copied by hand.
 */
export function showCopyState(
  state: CopyState,
  setState: (s: CopyState) => void,
  timer: { current: ReturnType<typeof setTimeout> | undefined },
): void {
  clearTimeout(timer.current);
  setState(state);
  if (state === "copied") timer.current = setTimeout(() => setState("idle"), COPIED_MS);
}

/** One copy button's state, and the click that copies `text`. */
export function useCopy(text: string): [CopyState, () => void] {
  const [state, setState] = useState<CopyState>("idle");
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  return [state, () => void copyText(text, (s) => showCopyState(s, setState, timer))];
}
