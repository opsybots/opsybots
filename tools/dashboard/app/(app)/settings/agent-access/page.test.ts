// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import {
  CAPABILITIES,
  DASHBOARD_MINUTES,
  MAKE_A_DIRECT_UPDATE,
  NEXT,
  SUBMIT,
  UPDATE_STACK,
  USE_EXISTING_TEMPLATE,
} from "@/lib/updates/copy";

/**
 * Settings, Agent access: the page for each role with the feature on and off. The config is read
 * from the environment the stack sets, so each test names the variables it needs.
 */

const h = vi.hoisted(() => ({
  role: "admin" as "admin" | "editor" | "viewer",
  readClientSecret: vi.fn<(clientId: string) => Promise<string>>(),
}));
const RANK = { viewer: 0, editor: 1, admin: 2 } as const;
vi.mock("@/lib/auth/rbac", () => ({
  CAPABILITIES: { read: "viewer", suppress: "editor", administer: "admin" },
  hasRole: async (min: keyof typeof RANK) => RANK[h.role] >= RANK[min],
}));
vi.mock("@/lib/auth/cognito", () => ({ readClientSecret: h.readClientSecret }));
vi.mock("./actions", () => ({ disconnectAgents: vi.fn() }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ refresh: () => {} }) }));

const { default: AgentAccessPage } = await import("./page");

const URL_ = "https://abc123.execute-api.us-east-1.amazonaws.com/app/mcp";
const ON_ENV = {
  OPSYBOTS_MCP_URL: URL_,
  OPSYBOTS_MCP_SIGN_IN_URL: "https://auth.example.test",
  OPSYBOTS_MCP_APPS_CLIENT_ID: "apps-client-id-111",
  OPSYBOTS_MCP_OPS_AGENT_CLIENT_ID: "ops-client-id-222",
  COGNITO_REGION: "us-east-1",
  COGNITO_USER_POOL_ID: "us-east-1_Abc123",
};
const STACK_ID = "arn:aws:cloudformation:us-east-1:123456789012:stack/opsybots-dashboard/abc";
const ALL = [...Object.keys(ON_ENV), "OPSYBOTS_STACK_ID", "AWS_REGION"];

function setEnv(vars: Record<string, string>) {
  for (const k of ALL) vi.stubEnv(k, "");
  for (const [k, v] of Object.entries(vars)) vi.stubEnv(k, v);
}

async function render(): Promise<string> {
  return renderToStaticMarkup(await AgentAccessPage());
}

const SECRET = "ops-client-secret-333";
const KEEP_PRIVATE = "Keep it private. It lets an Ops Agent finish signing in to this dashboard.";
const UNREADABLE = "The client secret could not be read. Reload this page to try again.";

beforeEach(() => {
  vi.unstubAllEnvs();
  h.role = "admin";
  h.readClientSecret.mockReset().mockResolvedValue(SECRET);
});

describe("/settings/agent-access, on", () => {
  beforeEach(() => setEnv(ON_ENV));

  it("gives a viewer the address and the steps for their own app, and nothing for Ops Agent", async () => {
    h.role = "viewer";
    const html = await render();
    expect(html).toContain("It sees only the accounts you can see, and cannot change anything.");
    expect(html).toContain(URL_);
    expect(html).toContain(`claude mcp add --transport http opsybots ${URL_}`);
    expect(html).toContain("apps-client-id-111");
    expect(html).toContain("What an agent reads is sent to the company that runs it.");
    expect(html).toContain("Disconnect my agents");
    expect(html).not.toContain("AWS Ops Agent");
    expect(html).not.toContain("ops-client-id-222");
    expect(html).not.toContain("auth.example.test");
    expect(html).not.toContain("EnableAgentAccess");
    expect(html).not.toContain("Agent access is off");
  });

  it.each(["viewer", "editor"] as const)("never reads the client secret when the role is %s, nor mentions one", async (role) => {
    h.role = role;
    const html = await render();
    expect(h.readClientSecret).not.toHaveBeenCalled();
    expect(html).not.toContain(SECRET);
    expect(html).not.toMatch(/secret/i);
    expect(html).not.toContain("Keep it private");
  });

  it("gives an admin the Ops Agent client's secret, with a word on keeping it", async () => {
    const html = await render();
    expect(h.readClientSecret.mock.calls).toEqual([["ops-client-id-222"]]);
    expect(html).toContain(SECRET);
    expect(html).toContain('aria-label="Copy client secret"');
    expect(html).toContain(KEEP_PRIVATE);
    expect(html).not.toContain(UNREADABLE);
  });

  it("still gives an admin the rest when the secret cannot be read, and logs only the error's name", async () => {
    const stderr = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    h.readClientSecret.mockRejectedValue(
      Object.assign(new Error(`not authorized, and ${SECRET}`), { name: "AccessDeniedException" }),
    );
    const html = await render();
    const lines = stderr.mock.calls.map(([line]) => JSON.parse(String(line)));
    stderr.mockRestore();
    expect(html).toContain(UNREADABLE);
    expect(html).not.toContain('aria-label="Copy client secret"');
    expect(html).not.toContain(KEEP_PRIVATE);
    expect(html).not.toContain("not authorized");
    expect(html).toContain("ops-client-id-222");
    expect(html).toContain("https://auth.example.test/oauth2/token");
    expect(lines).toEqual([
      { opsEvent: "ops_agent_secret_unreadable", level: "info", errorName: "AccessDeniedException" },
    ]);
  });

  it("gives an admin the values Ops Agent asks for, and the warning about whose login it is", async () => {
    const html = await render();
    expect(html).toContain("AWS Ops Agent");
    expect(html).toContain(
      "https://auth.example.test/oauth2/authorize?resource=" + encodeURIComponent(URL_) + "&amp;prompt=login",
    );
    expect(html).toContain("https://auth.example.test/oauth2/token");
    expect(html).toContain("ops-client-id-222");
    expect(html).toContain(`${URL_}/findings.read`);
    expect(html).toContain("tick Code Challenge Support, and use these values.");
    expect(html).not.toContain("leave the client secret empty");
    expect(html).toContain(
      "sign in as that viewer, not as yourself. Everyone who uses the Agent Space reads findings through this login.",
    );
    expect(html).toContain("Disconnect my agents");
  });

  it("gives Ops Agent four steps with every click, and the form's labels in its order", async () => {
    const html = await render();
    expect(html).toContain("Its temporary password goes to the email address you give.");
    expect(html).toContain(
      "In the Ops Agent console, open Capability Providers, find MCP Server and choose Register. Choose OAuth 3LO when it asks how to sign in, tick Code Challenge Support, and use these values.",
    );
    expect(html).toContain("Submit it, then sign in as that viewer, not as yourself.");
    expect(html).toContain(
      "Open your Agent Space, go to Capabilities, then MCP Servers, choose Add, and pick this server. Allow all its tools: they only read.",
    );
    const at = ["Name", "Endpoint URL", "Client ID", "Client Secret", "Exchange URL", "Authorization URL", "Scope"].map((l) =>
      html.indexOf(`>${l}</div>`),
    );
    expect(at.every((i) => i > 0)).toBe(true);
    expect([...at].sort((a, b) => a - b)).toEqual(at);
    for (const label of ["name", "endpoint URL", "client ID", "client secret", "exchange URL", "authorization URL", "scope"]) {
      expect(html).toContain(`aria-label="Copy ${label}"`);
    }
    expect(html).not.toContain("code challenge on");
  });

  it("names the server for Ops Agent, and says which boxes on the form to leave alone", async () => {
    const html = await render();
    expect(html).toMatch(/>Name<\/div>(?:(?!<\/div>).)*opsybots/);
    expect(html).toContain(
      "Leave &quot;Enable Dynamic Client Registration&quot; and &quot;Connect to endpoint using a private connection&quot; unticked.",
    );
  });

  it("tells an admin what Ops Agent says once its viewer is gone", async () => {
    expect(await render()).toContain(
      "If Ops Agent says no user tools are available, check that its viewer is still in Team.",
    );
  });

  it("puts the second Ops Agent step's sentence in a block, so the list spacing applies", async () => {
    const html = await render();
    expect(html).toMatch(/<div[^>]*>In the Ops Agent console/);
    expect(html).not.toMatch(/<span>In the Ops Agent console/);
  });

  it("names each copy button after its value", async () => {
    const html = await render();
    expect(html).toContain('aria-label="Copy address"');
    expect(html).toContain('aria-label="Copy client ID for other apps"');
    expect(html).toContain('aria-label="Copy authorization URL"');
    expect(html).toContain('aria-label="Copy endpoint URL"');
    expect(html).toContain('aria-label="Copy scope"');
  });
});

describe("/settings/agent-access, off", () => {
  it("tells an admin which parameter to change and links this stack", async () => {
    setEnv({ OPSYBOTS_STACK_ID: STACK_ID, AWS_REGION: "us-east-1" });
    const html = await render();
    expect(html).toContain("Agent access is off.");
    expect(html).toMatch(/Set <code[^>]*>EnableAgentAccess<\/code> to <code[^>]*>yes<\/code>\./);
    expect(html).toContain("us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/stackinfo?stackId=");
    expect(html).toContain(`Choose ${UPDATE_STACK}, then ${MAKE_A_DIRECT_UPDATE}.`);
    expect(html).toContain(`Choose ${USE_EXISTING_TEMPLATE}, then ${NEXT}.`);
    expect(html).toContain("Leave every other setting as it is");
    expect(html).toContain(`Under ${CAPABILITIES}, tick both boxes, then choose ${NEXT}.`);
    expect(html).toContain(`Choose ${SUBMIT}. It takes about ${DASHBOARD_MINUTES} minutes.`);
    expect(html).not.toContain("Disconnect my agents");
    expect(h.readClientSecret).not.toHaveBeenCalled();
    expect(html).not.toContain("execute-api");
    expect(html).not.toContain("claude mcp add");
  });

  it("still renders for an admin when the stack cannot be read, with no link", async () => {
    setEnv({});
    const html = await render();
    expect(html).toContain("Agent access is off.");
    expect(html).toContain("EnableAgentAccess");
    expect(html).not.toContain("console.aws.amazon.com");
    expect(html).not.toContain("undefined");
    expect(html).not.toContain("null");
  });

  it("says only that an admin can turn it on to a viewer", async () => {
    setEnv({ OPSYBOTS_STACK_ID: STACK_ID, AWS_REGION: "us-east-1" });
    h.role = "viewer";
    const html = await render();
    expect(html).toContain("Agent access is off. An admin can turn it on.");
    expect(html).not.toContain("EnableAgentAccess");
    expect(html).not.toContain("console.aws.amazon.com");
    expect(html).not.toContain("Disconnect my agents");
  });

  it("is off when any one variable is missing", async () => {
    setEnv({ ...ON_ENV, OPSYBOTS_MCP_OPS_AGENT_CLIENT_ID: "" });
    expect(await render()).toContain("Agent access is off.");
  });
});
