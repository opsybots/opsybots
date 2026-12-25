// SPDX-License-Identifier: Apache-2.0
import { CopyField } from "@/components/copy-field";
import { ChangeSettingSteps } from "@/components/updates/change-setting-steps";
import { DisconnectButton } from "./disconnect-button";

export interface OpsAgentValues {
  authorizationUrl: string;
  exchangeUrl: string;
  clientId: string;
  /** Null when it could not be read. */
  clientSecret: string | null;
  scope: string;
}

export type AgentAccessViewProps =
  | {
      on: true;
      url: string;
      appsClientId: string;
      /** Only for an admin; a viewer's page never carries these. */
      ops: OpsAgentValues | null;
    }
  | {
      on: false;
      isAdmin: boolean;
      /** The console page of this install's own stack, or null when it cannot be worked out. */
      stackUrl: string | null;
    };

function Heading({ children, badge }: { children: string; badge?: string }) {
  return (
    <div className="flex items-center justify-between gap-3">
      <h2 className="text-base font-semibold text-fg">{children}</h2>
      {badge ? (
        <span className="rounded-sm border border-line px-1.5 py-0.5 text-[0.625rem] font-medium uppercase tracking-wide text-fg-muted">
          {badge}
        </span>
      ) : null}
    </div>
  );
}

function Row({ name, children }: { name: string; children: React.ReactNode }) {
  return (
    <div className="space-y-1.5 rounded-xl border border-line bg-surface p-4">
      <div className="text-sm font-medium text-fg">{name}</div>
      {children}
    </div>
  );
}

function Labelled({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="space-y-1">
      <div className="text-xs font-medium text-fg-muted">{label}</div>
      {children}
    </div>
  );
}

function Off({ isAdmin, stackUrl }: { isAdmin: boolean; stackUrl: string | null }) {
  if (!isAdmin) {
    return (
      <p className="max-w-prose text-sm text-fg-muted">Agent access is off. An admin can turn it on.</p>
    );
  }
  return (
    <div className="space-y-3">
      <p className="max-w-prose text-sm text-fg">Agent access is off.</p>
      <p className="max-w-prose text-sm text-fg-muted">To turn it on, update this install&apos;s stack in AWS:</p>
      <ChangeSettingSteps stackUrl={stackUrl} parameter="EnableAgentAccess" value="yes" />
    </div>
  );
}

/** What the Agent access page shows, from plain values. The page decides who is looking and what is on. */
export function AgentAccessView(props: AgentAccessViewProps) {
  if (!props.on) {
    return (
      <div className="space-y-6">
        <header className="space-y-1 border-b border-line pb-5">
          <Heading badge="Off">Agent access</Heading>
          <p className="max-w-prose text-sm text-fg-muted">
            Connect your own AI agent so it can read your findings.
          </p>
        </header>
        <Off isAdmin={props.isAdmin} stackUrl={props.stackUrl} />
      </div>
    );
  }
  const { url, appsClientId, ops } = props;
  return (
    <div className="space-y-6">
      <header className="space-y-1 border-b border-line pb-5">
        <Heading badge="On">Agent access</Heading>
        <p className="max-w-prose text-sm text-fg-muted">
          Connect your own AI agent so it can read your findings. It sees only the accounts you can see, and
          cannot change anything.
        </p>
      </header>

      <Labelled label="Address">
        <CopyField value={url} label="address" />
      </Labelled>

      <div className="space-y-3">
        <Row name="Claude Code">
          <CopyField value={`claude mcp add --transport http opsybots ${url}`} label="Claude Code command" />
          <p className="text-xs text-fg-muted">Then run /mcp in Claude Code and sign in.</p>
        </Row>
        <Row name="VS Code">
          <p className="text-xs text-fg-muted">
            Run &quot;MCP: Add Server&quot;, choose HTTP, and paste the address.
          </p>
        </Row>
        <Row name="Claude app">
          <p className="text-xs text-fg-muted">Add a custom connector and paste the address.</p>
        </Row>
        <Row name="Other apps">
          <p className="text-xs text-fg-muted">Paste the address. If the app asks for a client ID, use this one.</p>
          <CopyField value={appsClientId} label="client ID for other apps" />
        </Row>
      </div>

      {ops ? (
        <section className="space-y-3 border-t border-line pt-5">
          <Heading badge="Admins">AWS Ops Agent</Heading>
          <ol className="max-w-prose list-decimal space-y-3 pl-5 text-sm text-fg-muted">
            <li>
              Add a viewer in Team for it, limited to the accounts it needs. Its temporary password goes to the
              email address you give.
            </li>
            <li className="space-y-2">
              <div>
                In the Ops Agent console, open Capability Providers, find MCP Server and choose Register. Choose
                OAuth 3LO when it asks how to sign in, tick Code Challenge Support, and use these values.
              </div>
              <div>
                Leave &quot;Enable Dynamic Client Registration&quot; and &quot;Connect to endpoint using a private
                connection&quot; unticked.
              </div>
              <div className="space-y-2">
                <Labelled label="Name">
                  <CopyField value="opsybots" label="name" />
                </Labelled>
                <Labelled label="Endpoint URL">
                  <CopyField value={url} label="endpoint URL" />
                </Labelled>
                <Labelled label="Client ID">
                  <CopyField value={ops.clientId} label="client ID" />
                </Labelled>
                <Labelled label="Client Secret">
                  {ops.clientSecret === null ? (
                    <p className="text-xs text-fg-muted">
                      The client secret could not be read. Reload this page to try again.
                    </p>
                  ) : (
                    <>
                      <CopyField value={ops.clientSecret} label="client secret" />
                      <p className="text-xs text-fg-muted">
                        Keep it private. It lets an Ops Agent finish signing in to this dashboard.
                      </p>
                    </>
                  )}
                </Labelled>
                <Labelled label="Exchange URL">
                  <CopyField value={ops.exchangeUrl} label="exchange URL" />
                </Labelled>
                <Labelled label="Authorization URL">
                  <CopyField value={ops.authorizationUrl} label="authorization URL" />
                </Labelled>
                <Labelled label="Scope">
                  <CopyField value={ops.scope} label="scope" />
                </Labelled>
              </div>
            </li>
            <li>
              Submit it, then sign in as that viewer, not as yourself. Everyone who uses the Agent Space reads
              findings through this login.
            </li>
            <li>
              Open your Agent Space, go to Capabilities, then MCP Servers, choose Add, and pick this server. Allow
              all its tools: they only read.
            </li>
          </ol>
          <p className="max-w-prose text-sm text-fg-muted">
            If Ops Agent says no user tools are available, check that its viewer is still in Team.
          </p>
        </section>
      ) : null}

      <p className="max-w-prose text-sm text-fg-muted">What an agent reads is sent to the company that runs it.</p>

      <section className="space-y-2 border-t border-line pt-5">
        <DisconnectButton />
      </section>
    </div>
  );
}
