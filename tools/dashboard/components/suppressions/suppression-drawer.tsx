// SPDX-License-Identifier: Apache-2.0
"use client";

import { Drawer } from "@/components/ui/drawer";
import { SuppressionForm } from "./suppression-form";
import type { Suppression } from "@/lib/schema/suppressions";

export function SuppressionDrawer({
  open,
  mode,
  initial,
  defaultAddedBy,
  pending,
  error,
  onSubmit,
  onClose,
}: {
  open: boolean;
  mode: "add" | "edit";
  initial: Suppression | null;
  defaultAddedBy: string;
  pending: boolean;
  error: string | null;
  onSubmit: (s: Suppression) => void;
  onClose: () => void;
}) {
  return (
    <Drawer open={open} title={mode === "add" ? "Add suppression" : "Edit suppression"} onClose={onClose}>
      {error ? (
        <div className="mb-3 rounded-md border border-status-risk/30 bg-status-risk/10 p-2 text-xs text-status-risk">
          {error}
        </div>
      ) : null}
      <SuppressionForm
        initial={initial}
        defaultAddedBy={defaultAddedBy}
        pending={pending}
        onSubmit={onSubmit}
        onCancel={onClose}
        submitLabel={mode === "add" ? "Add suppression" : "Save changes"}
      />
    </Drawer>
  );
}
