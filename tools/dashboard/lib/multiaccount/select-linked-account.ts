// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { NextResponse, type NextRequest } from "next/server";
import { NoAccessError } from "@/lib/auth/errors";
import { setSelectedAccount } from "@/lib/multiaccount/select-action";
import { getAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { resolveTenant } from "@/lib/tenancy/current-tenant";

// One text for every refusal, so a hidden, missing or inactive account cannot be told apart.
const CANNOT_OPEN = "This login cannot open that account.";

/**
 * For a link that names its account: select it and return null, or return the answer to send
 * instead. The caller checks its own parameters first.
 *
 * An RSC request gets an empty 204 and selects nothing. When the sign-in action redirects here,
 * Next fetches the link itself with that header and follows our redirect with no cookie jar, so the
 * selection would be lost and the page would show the account selected before. An answer that is not
 * RSC makes the browser open the link itself, which keeps the cookie.
 */
export async function selectLinkedAccount(
  request: NextRequest,
  accountId: string,
): Promise<NextResponse | null> {
  if (request.headers.has("RSC")) return new NextResponse(null, { status: 204 });

  let tenant;
  try {
    tenant = await resolveTenant();
  } catch (e) {
    if (e instanceof NoAccessError) return new NextResponse(CANNOT_OPEN, { status: 404 });
    throw e;
  }
  const options = await getAccountsRepo().listOptionsForTenant(tenant.tenantId, tenant.scope);
  if (!options.some((o) => o.accountId === accountId)) {
    return new NextResponse(CANNOT_OPEN, { status: 404 });
  }

  await setSelectedAccount(accountId);
  return null;
}
