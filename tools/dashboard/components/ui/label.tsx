// SPDX-License-Identifier: Apache-2.0
import { LabelHTMLAttributes } from "react";
import { cn } from "@/lib/utils";

export function Label({
  className,
  ...props
}: LabelHTMLAttributes<HTMLLabelElement>) {
  return (
    <label
      className={cn("text-xs font-medium text-fg-muted", className)}
      {...props}
    />
  );
}
