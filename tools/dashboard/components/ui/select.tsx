// SPDX-License-Identifier: Apache-2.0
import { forwardRef, SelectHTMLAttributes } from "react";
import { cn } from "@/lib/utils";

export const Select = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(
  ({ className, ...props }, ref) => (
    <select
      ref={ref}
      className={cn(
        "block w-full rounded-md border border-line bg-surface px-2.5 py-1.5 text-sm text-fg focus:border-accent focus:outline-hidden focus:ring-1 focus:ring-accent disabled:bg-surface-2 disabled:text-fg-faint",
        className,
      )}
      {...props}
    />
  ),
);
Select.displayName = "Select";
