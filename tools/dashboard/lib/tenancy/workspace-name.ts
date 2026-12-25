// SPDX-License-Identifier: Apache-2.0
import { z } from "zod";

/** The one workspace-name rule. Shared by the admin rename and the install bootstrap so the two
 *  cannot drift. */
export const WorkspaceName = z.string().trim().min(1).max(100);
