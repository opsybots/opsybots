// SPDX-License-Identifier: Apache-2.0

/** "A", "A and B", "A, B and C". Imports nothing, so a client component can use it. */
export function joinNames(names: string[]): string {
  return names.length < 2 ? names.join("") : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
}
