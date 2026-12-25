// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

const ctor = vi.fn();
vi.mock("@aws-sdk/client-sesv2", () => ({
  SESv2Client: class {
    constructor(config: unknown) {
      ctor(config);
    }
  },
}));

interface HandlerConfig {
  connectionTimeout?: number;
  requestTimeout?: number;
  throwOnRequestTimeout?: boolean;
}

async function construct(): Promise<HandlerConfig> {
  const { getSesClient } = await import("./ses");
  getSesClient();
  const cfg = ctor.mock.calls[0]![0] as { requestHandler?: HandlerConfig };
  return cfg.requestHandler ?? {};
}

describe("getSesClient", () => {
  beforeEach(() => {
    ctor.mockClear();
    vi.resetModules();
  });

  it("bounds the connection phase, so a blackholed socket cannot hang forever", async () => {
    // The AWS SDK v3 default for both timeouts is 0, meaning DISABLED. A stalled socket then
    // never settles and never errors, which is the exact shape of the wedge in #336.
    const rh = await construct();
    expect(rh.connectionTimeout).toBeGreaterThan(0);
  });

  it("bounds the whole request, and opts in to THROWING when it is breached", async () => {
    // throwOnRequestTimeout is the load-bearing half. Per @smithy/types: "users must also opt-in
    // for request timeout thrown errors. Without this setting, a breach of the request timeout
    // will be logged as a warning." A requestTimeout on its own therefore does NOT abort a hung
    // send; it just narrates it. Setting one without the other is a fix that does not fix.
    const rh = await construct();
    expect(rh.requestTimeout).toBeGreaterThan(0);
    expect(rh.throwOnRequestTimeout).toBe(true);
  });

  it("reuses one client across callers", async () => {
    const { getSesClient } = await import("./ses");
    getSesClient();
    getSesClient();
    expect(ctor).toHaveBeenCalledTimes(1);
  });
});
