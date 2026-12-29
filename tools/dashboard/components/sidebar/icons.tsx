// SPDX-License-Identifier: Apache-2.0
import type { IconName } from "@/lib/nav/config";

// Simple stroke icons (Feather-ish), one path per icon, currentColor.
const PATHS: Record<IconName, string> = {
  overview: "M4 4h6v6H4z M14 4h6v6h-6z M14 14h6v6h-6z M4 14h6v6H4z",
  findings: "M5 21V4 M5 4h11l-2.5 4 2.5 4H5",
  // A bot head, not the 3D carton this used to be: Fleet is the ten agents, and a shipping
  // box read as "package" on a product whose whole vocabulary is bots. The two `h.01`
  // zero-length segments are eyes, rendered as dots by strokeLinecap="round" (the same trick
  // `support` already uses for its question-mark dot).
  fleet: "M12 3v4 M5 7h14a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V9a2 2 0 0 1 2-2z M9 13h.01 M15 13h.01",
  reports: "M3 21h18 M7 21V11 M12 21V7 M17 21V3",
  // A cloud, not the office building this used to be: a building says "company". Chosen over a
  // chain link, a plug, a server stack and a hub-and-spokes node by rendering all of them at 18px
  // on the rail. It is the only candidate that is a single CLOSED shape, which is why it
  // survives that size best, and the label already carries "AWS Connections" so the glyph does
  // not have to work hard. The rejected options each collided with something: a server stack
  // reads as infrastructure, which is Fleet; a shield reads as security, which is a pillar;
  // exchange arrows read as refresh, which is Run now.
  connections: "M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z",
  settings: "M4 21v-7 M4 10V3 M12 21v-9 M12 8V3 M20 21v-5 M20 12V3 M2 14h4 M10 8h4 M18 16h4",
  support: "M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18z M12 17h.01 M9.1 9a3 3 0 0 1 5.8 1c0 2-3 2.5-3 4",
  practices: "M4 4h16v16H4z M8 12l3 3 6-6",
  profile: "M20 21a8 8 0 0 0-16 0 M12 13a5 5 0 1 0 0-10a5 5 0 0 0 0 10z",
  signout: "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4 M16 17l5-5-5-5 M21 12H9",
};

export function NavIcon({ name }: { name: IconName }) {
  return (
    <svg
      width="18"
      height="18"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      className="shrink-0"
      aria-hidden
    >
      <path d={PATHS[name]} />
    </svg>
  );
}
