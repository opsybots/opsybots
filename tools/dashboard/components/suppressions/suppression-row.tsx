// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { formatDateOnly, todayIso } from "@/lib/format";
import { suppressionStatus, type Row } from "@/lib/suppressions";

export function SuppressionRow({
  row,
  pending,
  flash,
  onEdit,
  onRemove,
}: {
  row: Row;
  pending: boolean;
  flash: boolean;
  onEdit: () => void;
  onRemove: () => void;
}) {
  const [confirming, setConfirming] = useState(false);
  const status = suppressionStatus(row, todayIso());
  const ids = row.resource_ids ?? [];
  const partial = ids.length > 0;
  return (
    <tr className={flash ? "bg-status-healthy/10" : "hover:bg-surface-2"}>
      <td className="px-3 py-2 align-top">
        <Badge tone={status.tone}>{status.label}</Badge>
        {flash ? (
          <span className="ml-1.5 text-[0.625rem] font-semibold text-status-healthy">saved ✓</span>
        ) : null}
      </td>
      <td className="px-3 py-2 align-top">
        <code className="break-all font-mono text-xs text-fg">{row.finding_id}</code>
        {partial ? (
          <details className="mt-1 text-xs text-fg-muted">
            <summary className="cursor-pointer">
              {ids.length} resource id{ids.length === 1 ? "" : "s"}
            </summary>
            <ul className="mt-1 space-y-0.5 font-mono text-[0.6875rem]">
              {ids.map((id) => (
                <li key={id} className="break-all">
                  {id}
                </li>
              ))}
            </ul>
          </details>
        ) : null}
      </td>
      <td className="px-3 py-2 align-top">
        <Badge tone={row.mode === "drop" ? "danger" : "info"}>{row.mode}</Badge>
        {partial ? (
          <Badge tone="warning" className="ml-1">
            partial
          </Badge>
        ) : null}
      </td>
      <td className="px-3 py-2 align-top text-fg-muted">{row.reason}</td>
      <td className="px-3 py-2 align-top text-xs text-fg-muted">
        <div>{formatDateOnly(row.added_at)}</div>
        <div className="text-fg-faint">{row.added_by}</div>
      </td>
      <td className="px-3 py-2 align-top text-xs text-fg-muted">
        {row.expires_at ? formatDateOnly(row.expires_at) : "—"}
      </td>
      <td className="px-3 py-2 align-top text-right">
        {confirming ? (
          <div className="flex items-center justify-end gap-2 text-xs">
            <span className="text-fg-muted">Remove?</span>
            <Button variant="ghost" size="sm" onClick={() => setConfirming(false)} disabled={pending}>
              Cancel
            </Button>
            <Button
              variant="danger"
              size="sm"
              onClick={() => {
                setConfirming(false);
                onRemove();
              }}
              disabled={pending}
            >
              Remove
            </Button>
          </div>
        ) : (
          <div className="flex justify-end gap-1">
            <Button variant="ghost" size="sm" onClick={onEdit} disabled={pending}>
              edit
            </Button>
            <Button variant="ghost" size="sm" onClick={() => setConfirming(true)} disabled={pending}>
              remove
            </Button>
          </div>
        )}
      </td>
    </tr>
  );
}
