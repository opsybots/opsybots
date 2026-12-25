// SPDX-License-Identifier: Apache-2.0
import "server-only";
import type { ReconcileOp } from "./reconcile";

export interface ReconcileIo {
  put(ruleName: string, scheduleExpression: string, state: "ENABLED" | "DISABLED"): Promise<void>;
  enable(ruleName: string): Promise<void>;
  disable(ruleName: string): Promise<void>;
}

/** Execute reconcile ops against the manager-role EventBridge IO. Returns the number applied. */
export async function applyReconcile(ops: ReconcileOp[], io: ReconcileIo): Promise<number> {
  for (const op of ops) {
    if (op.kind === "put") await io.put(op.ruleName, op.scheduleExpression, op.state);
    else if (op.kind === "enable") await io.enable(op.ruleName);
    else await io.disable(op.ruleName);
  }
  return ops.length;
}
