// SPDX-License-Identifier: Apache-2.0

/** The AWS account the page is about, as plain text: there is only one, so there is nothing to
 *  choose and it must not look like a control. Also says so when there is none. */
export function AccountLabel({ label }: { label: string }) {
  return (
    <span
      title={label}
      className="min-w-0 truncate text-xs leading-7 text-fg-muted lg:border-l lg:border-line lg:pl-4 lg:text-sm"
    >
      {label}
    </span>
  );
}
