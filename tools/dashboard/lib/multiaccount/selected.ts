// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { cookies } from "next/headers";
import { SELECTED_ACCOUNT_COOKIE } from "./cookie";

export async function getSelectedAccountId(): Promise<string | null> {
  const store = await cookies();
  return store.get(SELECTED_ACCOUNT_COOKIE)?.value ?? null;
}
