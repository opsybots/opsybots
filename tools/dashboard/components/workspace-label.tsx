// SPDX-License-Identifier: Apache-2.0

/** The workspace name, under the product name at the top of the rail. It is what makes the name
 *  visible to the people who use it: the install has one organization, so there is nothing to
 *  switch between. */
export function WorkspaceLabel({ name }: { name: string }) {
  return (
    <span title={name} className="truncate text-xs leading-4 text-sidebar-muted">
      {name}
    </span>
  );
}
