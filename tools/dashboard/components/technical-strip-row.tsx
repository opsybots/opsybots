// SPDX-License-Identifier: Apache-2.0
export function TechnicalStripRow({
  k,
  children,
}: {
  k: string;
  children: React.ReactNode;
}) {
  return (
    <div className="flex min-w-0 items-center gap-1.5 font-mono text-[0.625rem] leading-relaxed text-fg-muted">
      <span className="min-w-[3.625rem] text-fg-faint">{k}</span>
      <span className="truncate text-fg">{children}</span>
    </div>
  );
}
