// SPDX-License-Identifier: Apache-2.0
"use client";

import { createContext, useContext, useEffect, useRef, useState, type RefObject } from "react";
import { usePathname } from "next/navigation";
import { cn } from "@/lib/utils";

const NAV_ID = "app-nav";

const DrawerContext = createContext<{
  open: boolean;
  show: () => void;
  menuButton: RefObject<HTMLButtonElement | null>;
} | null>(null);

/**
 * The frame every signed-in page stands in: the sidebar beside the page. On a phone the sidebar is
 * a drawer that the top bar's `MenuButton` opens.
 *
 * While the drawer is open the page behind it is `inert`, so neither Tab nor a screen reader can
 * wander into what the backdrop covers, and Escape closes it. Focus goes to the drawer's close
 * button and comes back to the menu button.
 */
export function AppFrame({ sidebar, children }: { sidebar: React.ReactNode; children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  const pathname = usePathname();
  const menuButton = useRef<HTMLButtonElement>(null);
  const closeButton = useRef<HTMLButtonElement>(null);

  // Close the drawer whenever the route changes.
  useEffect(() => {
    setOpen(false);
  }, [pathname]);

  useEffect(() => {
    if (!open) return;
    const opener = menuButton.current;
    closeButton.current?.focus();
    const close = () => setOpen(false);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") close();
    };
    // A phone turned sideways can pass the width where the sidebar is always there. Left open, the
    // page would stay inert with nothing on screen to close.
    const wide = window.matchMedia("(min-width: 48rem)");
    document.addEventListener("keydown", onKey);
    wide.addEventListener("change", close);
    return () => {
      document.removeEventListener("keydown", onKey);
      wide.removeEventListener("change", close);
      opener?.focus({ preventScroll: true });
    };
  }, [open]);

  return (
    <DrawerContext.Provider value={{ open, show: () => setOpen(true), menuButton }}>
      <div className="min-h-screen md:flex">
        {open && (
          <div
            className="fixed inset-0 z-30 bg-black/50 md:hidden"
            onClick={() => setOpen(false)}
            aria-hidden
          />
        )}
        <aside
          id={NAV_ID}
          className={cn(
            "fixed inset-y-0 left-0 z-40 flex w-72 max-w-[85vw] shrink-0 flex-col overflow-y-auto bg-sidebar text-sidebar-fg",
            // Invisible, not only moved away: a closed drawer's links were still in the tab order.
            "invisible -translate-x-full transition-[translate,visibility] duration-200 ease-out motion-reduce:transition-none",
            "md:visible md:sticky md:top-0 md:h-screen md:w-60 md:translate-x-0",
            // Visible at once on the way in, because a hidden element cannot take focus.
            open && "visible translate-x-0 transition-[translate]",
          )}
        >
          <button
            ref={closeButton}
            type="button"
            onClick={() => setOpen(false)}
            aria-label="Close navigation"
            className="absolute right-2 top-2.5 flex h-11 w-11 items-center justify-center rounded-md text-sidebar-muted hover:bg-sidebar-hover hover:text-sidebar-fg-strong md:hidden"
          >
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden>
              <path d="M6 6l12 12M18 6L6 18" />
            </svg>
          </button>
          {sidebar}
        </aside>
        <div inert={open} className="flex min-h-screen min-w-0 flex-1 flex-col">
          {children}
        </div>
      </div>
    </DrawerContext.Provider>
  );
}

/** Opens the sidebar on a phone. Not drawn where the sidebar is always there. */
export function MenuButton() {
  const drawer = useContext(DrawerContext);
  if (!drawer) return null;
  return (
    <button
      ref={drawer.menuButton}
      type="button"
      onClick={drawer.show}
      aria-label="Open navigation"
      aria-expanded={drawer.open}
      aria-controls={NAV_ID}
      className="-ml-2.5 flex h-11 w-11 shrink-0 items-center justify-center rounded-md text-fg-muted hover:text-fg md:hidden"
    >
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden>
        <path d="M3 6h18M3 12h18M3 18h18" />
      </svg>
    </button>
  );
}
