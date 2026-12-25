// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { SecretUnavailableError } from "@/lib/secrets";
import { SERVICE_UNAVAILABLE_MESSAGE, UserFacingError, userFacingErrorMessage } from "./user-facing-error";

// Serverless Phase 3 (spec 5.4 item 1): the web Lambda reads the Cognito client secret by ARN, and
// a failed read rejects with a message naming COGNITO_CLIENT_SECRET_ARN. Public auth pages render
// whatever these helpers return, so the secret's configuration must never reach them (#478 class).
describe("userFacingErrorMessage", () => {
  it("maps a SecretUnavailableError to the generic message, naming no configuration", () => {
    const err = new SecretUnavailableError(
      "COGNITO_CLIENT_SECRET",
      "reading COGNITO_CLIENT_SECRET_ARN from Secrets Manager failed",
    );
    const message = userFacingErrorMessage(err, "Sign-in failed.");
    expect(message).toBe(SERVICE_UNAVAILABLE_MESSAGE);
    expect(message).not.toContain("COGNITO");
    expect(message).not.toContain("_ARN");
  });

  // Detection is by NAME: a bundler can load lib/secrets.ts in more than one chunk, and instanceof
  // then fails silently against the second copy of the class. This error is not an instance of the
  // class this file imported, only something carrying its name, and it must still be caught.
  it("maps any Error NAMED SecretUnavailableError, not only an instance of the imported class", () => {
    const err = Object.assign(
      new Error("COGNITO_CLIENT_SECRET is unavailable: reading COGNITO_CLIENT_SECRET_ARN from Secrets Manager failed"),
      { name: "SecretUnavailableError" },
    );
    expect(err).not.toBeInstanceOf(SecretUnavailableError);
    expect(userFacingErrorMessage(err, "Sign-in failed.")).toBe(SERVICE_UNAVAILABLE_MESSAGE);
  });

  // #653. The Cognito client throws a plain Error naming both variables when either is missing,
  // and every action passed a plain Error's message straight to the page. Showing a message is now
  // an allowlist by NAME, so this, and any other error nobody wrote for the person at the form,
  // gets the generic message.
  it("maps a plain Error naming configuration to the generic message", () => {
    const message = userFacingErrorMessage(
      new Error("COGNITO_REGION / COGNITO_CLIENT_ID are required"),
      "Sign-in failed.",
    );
    expect(message).toBe(SERVICE_UNAVAILABLE_MESSAGE);
    expect(message).not.toContain("COGNITO");
    expect(message).not.toContain("_ID");
  });

  it("maps a Cognito error that is not the user's own mistake to the generic message", () => {
    const err = Object.assign(new Error("User pool client 1a2b3c4d5e6f7g8h9i0j does not exist."), {
      name: "ResourceNotFoundException",
    });
    expect(userFacingErrorMessage(err, "Sign-in failed.")).toBe(SERVICE_UNAVAILABLE_MESSAGE);
  });

  // Cognito's messages for the user's own mistakes are written for the person at the form, so
  // they pass through unchanged. These are the names the logging already treats as user behavior
  // (isExpectedUserError, lib/observability/ops-event.ts), matched by name like the rest.
  it("passes a Cognito user-mistake message through unchanged, matched by name", () => {
    const err = Object.assign(new Error("Incorrect username or password."), { name: "NotAuthorizedException" });
    expect(userFacingErrorMessage(err, "Sign-in failed.")).toBe("Incorrect username or password.");
  });

  it("hides a NotAuthorizedException about the app client's secret, which names the client", () => {
    const err = Object.assign(new Error("Unable to verify secret hash for client 1example"), {
      name: "NotAuthorizedException",
    });
    expect(userFacingErrorMessage(err, "Sign-in failed.")).toBe(SERVICE_UNAVAILABLE_MESSAGE);
  });

  // Whatever Cognito's wording, a message naming the app client is configuration.
  it("hides any message that names the configured app client id", () => {
    vi.stubEnv("COGNITO_CLIENT_ID", "7exampleclientid");
    try {
      const err = Object.assign(new Error("Something about client 7exampleclientid."), { name: "CodeMismatchException" });
      expect(userFacingErrorMessage(err, "Invalid code.")).toBe(SERVICE_UNAVAILABLE_MESSAGE);
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("passes a UserFacingError's message through, matched by name", () => {
    expect(userFacingErrorMessage(new UserFacingError("not authenticated"), "x")).toBe("not authenticated");
    const copy = Object.assign(new Error("not authenticated"), { name: "UserFacingError" });
    expect(copy).not.toBeInstanceOf(UserFacingError);
    expect(userFacingErrorMessage(copy, "x")).toBe("not authenticated");
  });

  it("returns the fallback for a thrown value that is not an Error", () => {
    expect(userFacingErrorMessage("x", "Sign-in failed.")).toBe("Sign-in failed.");
    expect(userFacingErrorMessage(undefined, "Confirmation failed.")).toBe("Confirmation failed.");
  });
});

// Customer-edition spec 4.8. A failed secret read is in the customer's own account, so "on our
// side" would send them waiting on OpsyBots.
describe("userFacingErrorMessage's wording", () => {
  it("does not say the problem is on our side, and still names no configuration", () => {
    const err = new SecretUnavailableError(
      "COGNITO_CLIENT_SECRET",
      "reading COGNITO_CLIENT_SECRET_ARN from Secrets Manager failed",
    );
    const message = userFacingErrorMessage(err, "Sign-in failed.");
    expect(message).toBe("Something went wrong in the dashboard. Please try again in a few minutes.");
    expect(message).not.toContain("our side");
    expect(message).not.toContain("COGNITO");
  });
});
