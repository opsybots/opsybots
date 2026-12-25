// SPDX-License-Identifier: Apache-2.0
import { z } from "zod";

/** The one connection-name rule. Shared by the connect wizard and the admin rename so the
 *  two cannot drift. Display-only: every lookup keys off the AWS account id, never this. */
export const ConnectionName = z
  .string()
  .trim()
  .min(1, "Name is required")
  .max(100, "Name must be 100 characters or fewer");
