// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import {
  Suppression,
  type Suppression as SuppressionT,
  type SuppressionMode,
} from "@/lib/schema/suppressions";
import { isoNDaysFromNow, todayIso } from "@/lib/format";
import { affectedTotal } from "@/lib/findings";
import type { Finding } from "@/lib/schema/findings";
import { parseResourceIds } from "@/lib/suppressions";

type ExpiryChoice = "90d" | "180d" | "custom" | "never";

export interface SuppressionPrefill {
  finding_id: string;
  resource_ids: string[];
  /** How many resources the finding covers, which can exceed the ids it lists. */
  total: number;
}

/** Needs the whole Finding, never a slim row: the ids it lists become the partial scope. */
export function prefillFrom(f: Finding): SuppressionPrefill {
  return {
    finding_id: f.finding_id,
    resource_ids: f.resource.ids,
    total: affectedTotal(f.resource),
  };
}

export function SuppressionForm({
  initial,
  prefill,
  defaultAddedBy,
  pending,
  onSubmit,
  onCancel,
  submitLabel,
}: {
  initial: SuppressionT | null;
  prefill?: SuppressionPrefill;
  defaultAddedBy: string;
  pending: boolean;
  onSubmit: (s: SuppressionT) => void;
  onCancel: () => void;
  submitLabel: string;
}) {
  const [findingId, setFindingId] = useState(initial?.finding_id ?? prefill?.finding_id ?? "");
  const [mode, setMode] = useState<SuppressionMode>(initial?.mode ?? "ack");
  const [reason, setReason] = useState(initial?.reason ?? "");
  const [addedBy, setAddedBy] = useState(initial?.added_by ?? defaultAddedBy);
  const [addedAt] = useState(initial?.added_at ?? todayIso());
  const [expiryChoice, setExpiryChoice] = useState<ExpiryChoice>(
    initial?.expires_at === null || initial?.expires_at === undefined
      ? initial
        ? "never"
        : "90d"
      : "custom",
  );
  const [customExpiry, setCustomExpiry] = useState(initial?.expires_at ?? isoNDaysFromNow(90));
  const [resourceIdsText, setResourceIdsText] = useState(
    initial?.resource_ids && initial.resource_ids.length > 0
      ? initial.resource_ids.join("\n")
      : prefill?.resource_ids && prefill.resource_ids.length > 0
        ? prefill.resource_ids.join("\n")
        : "",
  );
  const [partial, setPartial] = useState(!!initial?.resource_ids && initial.resource_ids.length > 0);
  const [validation, setValidation] = useState<string | null>(null);
  const listed = prefill?.resource_ids.length ?? 0;
  const unlisted = prefill ? prefill.total - listed : 0;

  function effectiveExpiry(): string | null {
    switch (expiryChoice) {
      case "never":
        return null;
      case "90d":
        return isoNDaysFromNow(90);
      case "180d":
        return isoNDaysFromNow(180);
      case "custom":
        return customExpiry;
    }
  }

  function submit(e: React.FormEvent) {
    e.preventDefault();
    setValidation(null);
    if (expiryChoice === "custom" && !customExpiry) {
      setValidation("Custom expiry requires a date.");
      return;
    }
    const ids = partial ? parseResourceIds(resourceIdsText) : null;
    if (partial && (!ids || ids.length === 0)) {
      setValidation("Partial suppression requires at least one resource id.");
      return;
    }
    const candidate: SuppressionT = {
      finding_id: findingId.trim(),
      mode,
      resource_ids: ids && ids.length > 0 ? ids : null,
      reason: reason.trim(),
      added_by: addedBy.trim(),
      added_at: addedAt,
      expires_at: effectiveExpiry(),
    };
    const result = Suppression.safeParse(candidate);
    if (!result.success) {
      setValidation(
        result.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; "),
      );
      return;
    }
    onSubmit(result.data);
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <div className="space-y-1">
        <Label htmlFor="sf-finding-id">finding_id</Label>
        <Input
          id="sf-finding-id"
          value={findingId}
          onChange={(e) => setFindingId(e.target.value)}
          placeholder="cw-eip-unassociated-us-east-1"
          disabled={!!initial || !!prefill || pending}
          required
        />
        {initial ? (
          <p className="text-[0.6875rem] text-fg-faint">
            finding_id is fixed once added, so remove and re-add to change it.
          </p>
        ) : null}
      </div>

      <div className="space-y-1">
        <Label htmlFor="sf-mode">mode</Label>
        <Select
          id="sf-mode"
          value={mode}
          onChange={(e) => setMode(e.target.value as SuppressionMode)}
          disabled={pending}
        >
          <option value="ack">ack, keep in record, downgrade to info</option>
          <option value="drop">drop, omit from record entirely</option>
        </Select>
      </div>

      <div className="space-y-1">
        <Label htmlFor="sf-reason">reason</Label>
        <Textarea
          id="sf-reason"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          rows={2}
          placeholder="Why is this being suppressed?"
          disabled={pending}
          required
        />
      </div>

      <div className="space-y-1">
        <Label htmlFor="sf-added-by">added_by</Label>
        <Input
          id="sf-added-by"
          value={addedBy}
          onChange={(e) => setAddedBy(e.target.value)}
          disabled={pending}
          required
        />
        <p className="text-[0.6875rem] text-fg-faint">added {addedAt}</p>
      </div>

      <fieldset className="space-y-1">
        <legend className="text-xs font-medium text-fg-muted">expiry</legend>
        <div className="flex flex-wrap items-center gap-3 text-xs text-fg-muted">
          {(
            [
              ["90d", "90 days (default)"],
              ["180d", "180 days"],
              ["custom", "custom date"],
              ["never", "never"],
            ] as const
          ).map(([value, label]) => (
            <label key={value} className="flex items-center gap-1.5">
              <input
                type="radio"
                name="expiry"
                value={value}
                checked={expiryChoice === value}
                onChange={() => setExpiryChoice(value)}
                disabled={pending}
              />
              {label}
            </label>
          ))}
        </div>
        {expiryChoice === "custom" ? (
          <Input
            type="date"
            aria-label="custom expiry date"
            value={customExpiry}
            onChange={(e) => setCustomExpiry(e.target.value)}
            className="mt-1 max-w-xs"
            disabled={pending}
            required
          />
        ) : null}
      </fieldset>

      <fieldset className="space-y-1">
        <legend className="text-xs font-medium text-fg-muted">scope</legend>
        <div className="flex items-center gap-3 text-xs text-fg-muted">
          <label className="flex items-center gap-1.5">
            <input
              type="radio"
              name="scope"
              checked={!partial}
              onChange={() => setPartial(false)}
              disabled={pending}
            />
            whole finding
          </label>
          <label className="flex items-center gap-1.5">
            <input
              type="radio"
              name="scope"
              checked={partial}
              onChange={() => setPartial(true)}
              disabled={pending}
            />
            partial, specific resource ids only
          </label>
        </div>
        {prefill && unlisted > 0 ? (
          <p className="text-xs text-fg-muted">
            {`This finding lists only ${listed} of its ${prefill.total} resources. A partial suppression of those leaves the other ${unlisted} open.`}
          </p>
        ) : null}
        {partial ? (
          <Textarea
            aria-label="resource ids"
            value={resourceIdsText}
            onChange={(e) => setResourceIdsText(e.target.value)}
            rows={3}
            className="mt-1 font-mono text-xs"
            placeholder="One resource id per line (or comma-separated)"
            disabled={pending}
            required
          />
        ) : null}
      </fieldset>

      {validation ? (
        <div className="rounded-md border border-status-risk/30 bg-status-risk/10 p-2 text-xs text-status-risk">
          {validation}
        </div>
      ) : null}

      <div className="flex justify-end gap-2">
        <Button type="button" variant="outline" size="sm" onClick={onCancel} disabled={pending}>
          Cancel
        </Button>
        <Button type="submit" variant="accent" size="sm" disabled={pending}>
          {pending ? "Saving…" : submitLabel}
        </Button>
      </div>
    </form>
  );
}
