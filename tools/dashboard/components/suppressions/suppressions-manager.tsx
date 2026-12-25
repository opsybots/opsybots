// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState, useTransition } from "react";
import { Button } from "@/components/ui/button";
import { SuppressionsTable } from "./suppressions-table";
import { SuppressionDrawer } from "./suppression-drawer";
import { saveSuppressions } from "@/app/(app)/agents/[agent_id]/suppressions/actions";
import {
  toRows,
  rowsToFile,
  upsertSuppression,
  removeSuppression,
  newRowKey,
  type Row,
} from "@/lib/suppressions";
import type { Suppression, SuppressionFile } from "@/lib/schema/suppressions";

type DrawerState =
  | { open: false }
  | { open: true; mode: "add" }
  | { open: true; mode: "edit"; rowKey: string };

export function SuppressionsManager({
  agent_id,
  accountId,
  initial,
  defaultAddedBy,
}: {
  agent_id: string;
  /** The account these rows came from, sent back with every save. */
  accountId: string | null;
  initial: SuppressionFile;
  defaultAddedBy: string;
}) {
  const [rows, setRows] = useState<Row[]>(() => toRows(initial));
  const [drawer, setDrawer] = useState<DrawerState>({ open: false });
  const [drawerError, setDrawerError] = useState<string | null>(null);
  const [rowError, setRowError] = useState<{ rowKey: string; message: string } | null>(null);
  const [flashKey, setFlashKey] = useState<string | null>(null);
  const [pending, startTransition] = useTransition();

  function persist(
    nextRows: Row[],
    opts: { flashKey?: string; onError: (msg: string) => void; onOk: () => void },
  ) {
    const doc: SuppressionFile = rowsToFile(initial, nextRows);
    startTransition(async () => {
      const res = await saveSuppressions({ agent_id, account_id: accountId, doc });
      if (!res.ok) {
        const e = res.error;
        opts.onError(
          e && "code" in e ? `${e.code} on ${e.resource}: ${e.message}` : e?.message ?? "save failed",
        );
        return;
      }
      setRows(nextRows);
      opts.onOk();
      if (opts.flashKey !== undefined) {
        const key = opts.flashKey;
        setFlashKey(key);
        setTimeout(() => setFlashKey((cur) => (cur === key ? null : cur)), 2000);
      }
    });
  }

  function handleSubmit(entry: Suppression) {
    setDrawerError(null);
    const rowKey = drawer.open && drawer.mode === "edit" ? drawer.rowKey : newRowKey();
    persist(upsertSuppression(rows, entry, rowKey), {
      flashKey: rowKey,
      onError: setDrawerError,
      onOk: () => setDrawer({ open: false }),
    });
  }

  function handleRemove(rowKey: string) {
    setRowError(null);
    persist(removeSuppression(rows, rowKey), {
      onError: (msg) => setRowError({ rowKey, message: msg }),
      onOk: () => {},
    });
  }

  const editingRow =
    drawer.open && drawer.mode === "edit"
      ? rows.find((r) => r._key === drawer.rowKey) ?? null
      : null;

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div className="text-sm text-fg-muted">
          {rows.length} entr{rows.length === 1 ? "y" : "ies"}
        </div>
        <Button
          variant="accent"
          size="sm"
          onClick={() => {
            setDrawerError(null);
            setRowError(null);
            setDrawer({ open: true, mode: "add" });
          }}
          disabled={pending}
        >
          + Add suppression
        </Button>
      </div>

      {rows.length === 0 ? (
        <div className="rounded-xl border border-dashed border-line bg-surface-2 p-6 text-center text-sm text-fg-muted">
          No suppressions yet. Click{" "}
          <span className="font-medium text-fg">+ Add suppression</span> to mute a finding.
        </div>
      ) : (
        <SuppressionsTable
          rows={rows}
          pending={pending}
          flashKey={flashKey}
          onEdit={(rowKey) => {
            setDrawerError(null);
            setRowError(null);
            setDrawer({ open: true, mode: "edit", rowKey });
          }}
          onRemove={handleRemove}
        />
      )}

      {rowError ? (
        <div className="rounded-md border border-status-risk/30 bg-status-risk/10 p-2 text-xs text-status-risk">
          {rowError.message}
        </div>
      ) : null}

      <SuppressionDrawer
        open={drawer.open}
        mode={drawer.open && drawer.mode === "edit" ? "edit" : "add"}
        initial={editingRow}
        defaultAddedBy={defaultAddedBy}
        pending={pending}
        error={drawerError}
        onSubmit={handleSubmit}
        onClose={() => {
          setDrawer({ open: false });
          setDrawerError(null);
        }}
      />
    </div>
  );
}
