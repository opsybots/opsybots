// SPDX-License-Identifier: Apache-2.0
import { forwardRef, TextareaHTMLAttributes } from "react";
import { cn } from "@/lib/utils";

export const Textarea = forwardRef<
  HTMLTextAreaElement,
  TextareaHTMLAttributes<HTMLTextAreaElement>
>(({ className, ...props }, ref) => (
  <textarea
    ref={ref}
    className={cn(
      "block w-full rounded-md border border-line bg-surface px-2.5 py-1.5 text-sm text-fg placeholder:text-fg-faint focus:border-accent focus:outline-hidden focus:ring-1 focus:ring-accent disabled:bg-surface-2 disabled:text-fg-faint",
      className,
    )}
    {...props}
  />
));
Textarea.displayName = "Textarea";
