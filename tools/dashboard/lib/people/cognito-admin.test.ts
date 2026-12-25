// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, afterEach } from "vitest";
import {
  AdminCreateUserCommand,
  AdminDeleteUserCommand,
  AdminGetUserCommand,
  AdminSetUserPasswordCommand,
  AdminUserGlobalSignOutCommand,
  ListUsersCommand,
  UserNotFoundException,
  UsernameExistsException,
  type CognitoIdentityProviderClient,
} from "@aws-sdk/client-cognito-identity-provider";
import { getCognitoAdmin, makeCognitoAdmin, COGNITO_ADMIN_HTTP_TIMEOUTS } from "./cognito-admin";

// Only getCognitoAdmin's own client construction needs this; every other test below injects its
// own fake client via makeCognitoAdmin and never touches the real constructor. Spread the real
// module so the exception/command classes used by instanceof checks throughout this file, and by
// cognito-admin.ts itself, stay the same real classes.
const ctor = vi.fn();
vi.mock("@aws-sdk/client-cognito-identity-provider", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@aws-sdk/client-cognito-identity-provider")>();
  return {
    ...actual,
    CognitoIdentityProviderClient: class {
      constructor(config: unknown) {
        ctor(config);
      }
    },
  };
});

const POOL = "us-east-1_TestPool";

/**
 * A client whose send() answers by command class. makeCognitoAdmin takes the client as a
 * dependency, so a fake with one send function is all these tests need; the repo has no
 * aws-sdk-client-mock and does not need one.
 */
function fakeClient(answer: (command: object) => unknown) {
  const send = vi.fn(async (command: object) => answer(command));
  const admin = makeCognitoAdmin({
    client: { send } as unknown as CognitoIdentityProviderClient,
    userPoolId: POOL,
  });
  return { admin, send };
}

const userExists = () =>
  new UsernameExistsException({ message: "An account with the given email already exists.", $metadata: {} });
const userNotFound = () => new UserNotFoundException({ message: "User does not exist.", $metadata: {} });
const named = (name: string) => Object.assign(new Error(name), { name });
const withSub = (sub: string) => ({
  UserAttributes: [
    { Name: "email", Value: "someone@example.com" },
    { Name: "sub", Value: sub },
  ],
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("createLogin", () => {
  it("creates the login with a verified email and email delivery, then reads its sub", async () => {
    const { admin, send } = fakeClient((c) => {
      if (c instanceof AdminCreateUserCommand) return { User: {} };
      if (c instanceof AdminGetUserCommand) return withSub("sub-new");
      throw new Error("unexpected command");
    });

    expect(await admin.createLogin("new@example.com")).toEqual({ sub: "sub-new", created: true });
    expect(send).toHaveBeenCalledTimes(2);
    const create = send.mock.calls[0]![0];
    expect(create).toBeInstanceOf(AdminCreateUserCommand);
    expect((create as AdminCreateUserCommand).input).toEqual({
      UserPoolId: POOL,
      Username: "new@example.com",
      UserAttributes: [
        { Name: "email", Value: "new@example.com" },
        { Name: "email_verified", Value: "true" },
      ],
      DesiredDeliveryMediums: ["EMAIL"],
    });
    const get = send.mock.calls[1]![0];
    expect(get).toBeInstanceOf(AdminGetUserCommand);
    expect((get as AdminGetUserCommand).input).toEqual({ UserPoolId: POOL, Username: "new@example.com" });
  });

  // UsernameExists is Cognito refusing to create, so nothing was created and nothing was emailed.
  // The caller still needs the existing login's sub, which is what makes a repeat run idempotent.
  it("reports an existing login as not created and still reads its sub", async () => {
    const { admin, send } = fakeClient((c) => {
      if (c instanceof AdminCreateUserCommand) throw userExists();
      if (c instanceof AdminGetUserCommand) return withSub("sub-old");
      throw new Error("unexpected command");
    });

    expect(await admin.createLogin("old@example.com")).toEqual({ sub: "sub-old", created: false });
    expect(send).toHaveBeenCalledTimes(2);
    expect(send.mock.calls[0]![0]).toBeInstanceOf(AdminCreateUserCommand);
    expect(send.mock.calls[1]![0]).toBeInstanceOf(AdminGetUserCommand);
  });

  it("propagates any other Cognito error without reading a sub", async () => {
    const { admin, send } = fakeClient(() => {
      throw named("InvalidParameterException");
    });

    await expect(admin.createLogin("bad@example.com")).rejects.toThrow("InvalidParameterException");
    expect(send).toHaveBeenCalledTimes(1);
  });

  it("refuses a login that comes back without a sub", async () => {
    const { admin } = fakeClient((c) => {
      if (c instanceof AdminCreateUserCommand) return { User: {} };
      return { UserAttributes: [{ Name: "email", Value: "new@example.com" }] };
    });

    await expect(admin.createLogin("new@example.com")).rejects.toThrow(/without a sub/);
  });
});

describe("resendLogin", () => {
  it("asks Cognito to resend the temporary password by email", async () => {
    const { admin, send } = fakeClient(() => ({ User: {} }));

    await admin.resendLogin("new@example.com");
    const cmd = send.mock.calls[0]![0];
    expect(cmd).toBeInstanceOf(AdminCreateUserCommand);
    expect((cmd as AdminCreateUserCommand).input).toEqual({
      UserPoolId: POOL,
      Username: "new@example.com",
      MessageAction: "RESEND",
      DesiredDeliveryMediums: ["EMAIL"],
    });
  });

  // Cognito accepts RESEND only while the login is FORCE_CHANGE_PASSWORD. The action explains the
  // refusal to the admin, so it must arrive there unchanged.
  it("propagates Cognito's refusal for the caller to explain", async () => {
    const { admin } = fakeClient(() => {
      throw named("UnsupportedUserStateException");
    });

    await expect(admin.resendLogin("done@example.com")).rejects.toThrow("UnsupportedUserStateException");
  });
});

describe("endSignIns", () => {
  it("signs the person out everywhere on this pool", async () => {
    const { admin, send } = fakeClient(() => ({}));
    await admin.endSignIns("bob@example.com");
    expect(send).toHaveBeenCalledTimes(1);
    const command = send.mock.calls[0]![0];
    expect(command).toBeInstanceOf(AdminUserGlobalSignOutCommand);
    expect((command as AdminUserGlobalSignOutCommand).input).toEqual({ UserPoolId: POOL, Username: "bob@example.com" });
  });

  it("propagates a Cognito error", async () => {
    const { admin } = fakeClient(() => {
      throw named("AccessDeniedException");
    });
    await expect(admin.endSignIns("bob@example.com")).rejects.toThrow("AccessDeniedException");
  });
});

describe("replacePassword", () => {
  const passwordOf = (command: object) => (command as AdminSetUserPasswordCommand).input.Password!;

  it("sets a temporary password that meets the pool's rules, and returns nothing", async () => {
    const { admin, send } = fakeClient(() => ({}));
    expect(await admin.replacePassword("bob@example.com")).toBeUndefined();
    expect(send).toHaveBeenCalledTimes(1);
    const command = send.mock.calls[0]![0];
    expect(command).toBeInstanceOf(AdminSetUserPasswordCommand);
    expect((command as AdminSetUserPasswordCommand).input).toEqual({
      UserPoolId: POOL,
      Username: "bob@example.com",
      Password: expect.any(String),
      // Temporary is what puts the login back in the one state Resend works in.
      Permanent: false,
    });
    const password = passwordOf(command);
    expect(password.length).toBeGreaterThanOrEqual(40);
    expect(password.length).toBeLessThanOrEqual(256); // Cognito's limit
    // One of each kind up front, so the pool's rules are met every time and not only by chance.
    expect(password).toMatch(/^[A-Z][a-z][0-9]/);
    expect(password).not.toMatch(/\s/);
  });

  it("uses a new random password every time", async () => {
    const { admin, send } = fakeClient(() => ({}));
    for (let i = 0; i < 20; i++) await admin.replacePassword("bob@example.com");
    expect(new Set(send.mock.calls.map((c) => passwordOf(c[0]))).size).toBe(20);
  });

  it("propagates a Cognito error", async () => {
    const { admin } = fakeClient(() => {
      throw userNotFound();
    });
    await expect(admin.replacePassword("gone@example.com")).rejects.toBeInstanceOf(UserNotFoundException);
  });
});

describe("deleteLogin", () => {
  it("deletes the login", async () => {
    const { admin, send } = fakeClient(() => ({}));

    expect(await admin.deleteLogin("bob@example.com")).toEqual({ deleted: true });
    const cmd = send.mock.calls[0]![0];
    expect(cmd).toBeInstanceOf(AdminDeleteUserCommand);
    expect((cmd as AdminDeleteUserCommand).input).toEqual({ UserPoolId: POOL, Username: "bob@example.com" });
  });

  // What lets a second Remove finish a first one that failed after deleting the login.
  it("counts a login that is already gone as done", async () => {
    const { admin } = fakeClient(() => {
      throw userNotFound();
    });

    expect(await admin.deleteLogin("gone@example.com")).toEqual({ deleted: false });
  });

  it("propagates any other error", async () => {
    const { admin } = fakeClient(() => {
      throw named("AccessDeniedException");
    });

    await expect(admin.deleteLogin("bob@example.com")).rejects.toThrow("AccessDeniedException");
  });
});

describe("pendingEmails", () => {
  it("collects the logins nobody has signed in to, across every page, lower-cased", async () => {
    const pages: Record<string, unknown> = {
      first: {
        Users: [
          { Username: "a", UserStatus: "FORCE_CHANGE_PASSWORD", Attributes: [{ Name: "email", Value: "New@Example.com" }] },
          { Username: "b", UserStatus: "CONFIRMED", Attributes: [{ Name: "email", Value: "done@example.com" }] },
          // No email attribute: nothing to match a member on, so it is skipped rather than guessed.
          { Username: "c", UserStatus: "FORCE_CHANGE_PASSWORD", Attributes: [] },
        ],
        PaginationToken: "page-2",
      },
      "page-2": {
        Users: [
          { Username: "d", UserStatus: "FORCE_CHANGE_PASSWORD", Attributes: [{ Name: "email", Value: "late@example.com" }] },
        ],
      },
    };
    const { admin, send } = fakeClient((c) => {
      if (!(c instanceof ListUsersCommand)) throw new Error("unexpected command");
      return pages[c.input.PaginationToken ?? "first"];
    });

    expect(await admin.pendingEmails()).toEqual(new Set(["new@example.com", "late@example.com"]));
    expect(send).toHaveBeenCalledTimes(2);
    const first = (send.mock.calls[0]![0] as ListUsersCommand).input;
    expect(first.UserPoolId).toBe(POOL);
    expect(first.PaginationToken).toBeUndefined();
    expect((send.mock.calls[1]![0] as ListUsersCommand).input.PaginationToken).toBe("page-2");
  });
});

describe("getCognitoAdmin", () => {
  it("throws a clear error naming both variables when either is missing", () => {
    vi.stubEnv("COGNITO_REGION", "us-east-1");
    vi.stubEnv("COGNITO_USER_POOL_ID", undefined);
    expect(() => getCognitoAdmin()).toThrow(/COGNITO_REGION and COGNITO_USER_POOL_ID/);

    vi.stubEnv("COGNITO_REGION", undefined);
    vi.stubEnv("COGNITO_USER_POOL_ID", POOL);
    expect(() => getCognitoAdmin()).toThrow(/COGNITO_REGION and COGNITO_USER_POOL_ID/);
  });

  it("builds an admin when both are set, without calling Cognito, bounding the client's HTTP timeouts", () => {
    vi.stubEnv("COGNITO_REGION", "us-east-1");
    vi.stubEnv("COGNITO_USER_POOL_ID", POOL);
    const admin = getCognitoAdmin();
    expect(typeof admin.createLogin).toBe("function");
    expect(typeof admin.resendLogin).toBe("function");
    expect(typeof admin.deleteLogin).toBe("function");
    expect(typeof admin.pendingEmails).toBe("function");
    // Must not fall back to the SDK's own default of NO timeout at all: see
    // COGNITO_ADMIN_HTTP_TIMEOUTS's doc comment.
    expect(ctor).toHaveBeenCalledTimes(1);
    expect(ctor.mock.calls[0]![0]).toEqual({
      region: "us-east-1",
      requestHandler: COGNITO_ADMIN_HTTP_TIMEOUTS,
    });
  });
});
