// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { emptyAccountChipLabel } from "./sidebar-extras";
import type { ViewerScope } from "@/lib/auth/viewer-scope";

const ALL: ViewerScope = { kind: "all" };
const SCOPED_EMPTY: ViewerScope = { kind: "accounts", accountIds: [] };

// AccountChip itself is a plain function component (see components/sidebar/account-chip.tsx);
// what actually varies is which label the async AccountSwitcherSlot picks for the zero-accounts
// case. That slot resolves a session, a tenant and a DB-backed scope before it ever renders, so
// rather than stand up that whole path (or a jsdom harness this suite doesn't otherwise use),
// the label choice was pulled out as `emptyAccountChipLabel`, a pure function of
// (scope). Testing it directly covers the same behavior with no DOM and no mocking.
describe("emptyAccountChipLabel", () => {
  it("tells a scoped member with no accounts that none are assigned, not that none are connected", () => {
    expect(emptyAccountChipLabel(SCOPED_EMPTY)).toBe("No accounts assigned");
  });

  it("still says no account connected for an unscoped member in an empty tenant", () => {
    expect(emptyAccountChipLabel(ALL)).toBe("No account connected");
  });
});
