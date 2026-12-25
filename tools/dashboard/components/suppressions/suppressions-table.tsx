// SPDX-License-Identifier: Apache-2.0
import { SuppressionRow } from "./suppression-row";
import type { Row } from "@/lib/suppressions";

export function SuppressionsTable({
  rows,
  pending,
  flashKey,
  onEdit,
  onRemove,
}: {
  rows: Row[];
  pending: boolean;
  flashKey: string | null;
  onEdit: (rowKey: string) => void;
  onRemove: (rowKey: string) => void;
}) {
  return (
    <div className="overflow-x-auto rounded-xl border border-line bg-surface shadow-xs">
      <table className="min-w-full divide-y divide-line">
        <thead className="bg-surface-2 text-left text-[0.6875rem] uppercase tracking-wide text-fg-faint">
          <tr>
            <th scope="col" className="px-3 py-2 font-medium">Status</th>
            <th scope="col" className="px-3 py-2 font-medium">Finding</th>
            <th scope="col" className="px-3 py-2 font-medium">Mode</th>
            <th scope="col" className="px-3 py-2 font-medium">Reason</th>
            <th scope="col" className="px-3 py-2 font-medium">Added</th>
            <th scope="col" className="px-3 py-2 font-medium">Expires</th>
            <th scope="col" className="px-3 py-2" />
          </tr>
        </thead>
        <tbody className="divide-y divide-line-subtle text-sm">
          {rows.map((r) => (
            <SuppressionRow
              key={r._key}
              row={r}
              pending={pending}
              flash={flashKey === r._key}
              onEdit={() => onEdit(r._key)}
              onRemove={() => onRemove(r._key)}
            />
          ))}
        </tbody>
      </table>
    </div>
  );
}
