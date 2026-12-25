// SPDX-License-Identifier: Apache-2.0

/**
 * An error whose message is safe to hand to the caller as it stands. Anything else that goes wrong
 * in a tool is not a ToolError, and is turned into one fixed sentence further out.
 */
export class ToolError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ToolError";
  }
}
