// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { AwsAccessError, asAwsError, asAwsAccessError } from "./errors";

describe("asAwsError", () => {
  it("reads name and message off an SDK error", () => {
    const e = Object.assign(new Error("nope"), { name: "AccessDeniedException" });
    expect(asAwsError(e)).toEqual({ code: "AccessDeniedException", message: "nope" });
  });

  it("falls back for a non-error value", () => {
    expect(asAwsError("boom")).toEqual({ code: "UnknownError", message: "boom" });
  });
});

describe("asAwsAccessError", () => {
  it("carries the resource, code and message onto a typed error", () => {
    const e = Object.assign(new Error("not authorized"), { name: "AccessDeniedException" });
    const wrapped = asAwsAccessError("the control plane key", e);

    expect(wrapped).toBeInstanceOf(AwsAccessError);
    expect(wrapped.resource).toBe("the control plane key");
    expect(wrapped.code).toBe("AccessDeniedException");
    expect(wrapped.message).toBe("not authorized");
  });

  /**
   * The origin decides which advice the customer is given, so the default matters: every S3,
   * Lambda and EventBridge throw site predates the field and means "the customer's account", and
   * it must keep meaning that without each one restating it.
   */
  it("defaults to a customer-side origin", () => {
    expect(asAwsAccessError("s3://b/", new Error("y")).origin).toBe("customer");
    expect(new AwsAccessError("s3://b/", "AccessDenied", "denied").origin).toBe("customer");
  });

  it("carries a platform origin when the failing resource is ours", () => {
    const e = asAwsAccessError("the control plane encryption key", new Error("y"), "platform");
    expect(e.origin).toBe("platform");
    expect(new AwsAccessError("k", "c", "m", "platform").origin).toBe("platform");
  });

  /** Pages branch on `instanceof`, so the subclass identity has to survive. */
  it("is catchable as AwsAccessError", () => {
    const thrown = asAwsAccessError("x", new Error("y"));
    expect(thrown.name).toBe("AwsAccessError");
  });
});

import { AwsAccessError as FromS3 } from "@/lib/aws/s3";
import { AwsAccessError as FromLambda } from "@/lib/aws/lambda";
import { AwsAccessError as FromEventBridge } from "@/lib/aws/eventbridge";

/**
 * Every page catches `AwsAccessError` imported from one module and checks it with `instanceof`.
 * Three separately-declared classes with the same name and shape do not satisfy `instanceof` each
 * other, so a second declaration silently makes its own throw sites uncatchable.
 */
describe("AwsAccessError identity", () => {
  it("is one class across every AWS module that throws it", () => {
    expect(FromS3).toBe(AwsAccessError);
    expect(FromLambda).toBe(AwsAccessError);
    expect(FromEventBridge).toBe(AwsAccessError);
  });

  it("makes a lambda-thrown error catchable by a page importing from s3", () => {
    const thrown = new FromLambda("lambda:GetFunction", "AccessDeniedException", "denied");
    expect(thrown instanceof FromS3).toBe(true);
  });
});
