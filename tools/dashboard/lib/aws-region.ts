// SPDX-License-Identifier: Apache-2.0
const REGION = /^[a-z]{2,4}(-(gov|iso[a-z]?|de))?-(north|south|east|west|central|northeast|northwest|southeast|southwest)-\d{1,2}$/;

/** Whether a value is shaped like an AWS region name, so it is safe to put in a sentence or in a link's host. */
export function isAwsRegion(value: string): boolean {
  return REGION.test(value);
}
