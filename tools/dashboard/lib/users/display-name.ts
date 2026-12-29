// SPDX-License-Identifier: Apache-2.0
import { z } from "zod";

/** The one display-name rule, the profile form's, the same way WorkspaceName is the one
 *  workspace-name rule. */
export const DisplayName = z.string().trim().min(1).max(80);

/**
 * The single letter shown in the top bar's user menu button.
 *
 * Splits by CODE POINT, not by UTF-16 unit: `"..."[0]` on a name starting with an astral
 * character (an emoji, or any character outside the BMP) yields half a surrogate pair, which
 * renders as a replacement glyph. Every pre-existing user has a NULL name until they set one, so
 * the label this receives is routinely an email address rather than a name, and a name that is
 * entirely whitespace or punctuation is reachable through the retired invite path, which landed an
 * invalid name as NULL rather than failing. Hence the fallback rather than a non-null assertion.
 */
export function avatarInitial(label: string): string {
  return [...label.trim()][0]?.toUpperCase() ?? "?";
}
