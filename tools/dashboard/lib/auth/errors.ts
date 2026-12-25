// SPDX-License-Identifier: Apache-2.0
/** Authenticated but lacks the required role for an action. */
export class Forbidden extends Error {
  constructor(message = "forbidden") {
    super(message);
    this.name = "Forbidden";
  }
}

/** Authenticated but not provisioned into any tenant (no membership). */
export class NoAccessError extends Error {
  constructor(message = "no access") {
    super(message);
    this.name = "NoAccessError";
  }
}
