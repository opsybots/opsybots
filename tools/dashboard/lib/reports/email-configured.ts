// SPDX-License-Identifier: Apache-2.0

/** Whether this install can email the weekly report at all. The dashboard template sets
 *  REPORT_FROM_EMAIL from its ReportSenderEmail parameter, on the jobs function that sends and on
 *  the web function that says whether email works; with the parameter empty neither has it. Read
 *  per call, so it follows the environment. */
export function reportEmailConfigured(): boolean {
  return Boolean(process.env.REPORT_FROM_EMAIL);
}
