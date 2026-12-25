// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import converter, { type ApiGatewayRestEvent } from "./apigw-converter";

const API_HOST = "abc123.execute-api.us-east-1.amazonaws.com";
const DOMAIN = "dash.example.com";

/** A REST (payload 1.0) event for GET /app/fleet on the bare execute-api address. */
function restEvent(over: Partial<ApiGatewayRestEvent> = {}): ApiGatewayRestEvent {
  return {
    resource: "/{proxy+}",
    path: "/fleet",
    httpMethod: "GET",
    headers: { Host: API_HOST, Accept: "text/html" },
    multiValueHeaders: { Host: [API_HOST], Accept: ["text/html"] },
    queryStringParameters: null,
    multiValueQueryStringParameters: null,
    pathParameters: { proxy: "fleet" },
    stageVariables: null,
    requestContext: {
      stage: "app",
      path: "/app/fleet",
      domainName: API_HOST,
      identity: { sourceIp: "198.51.100.10" },
    },
    body: null,
    isBase64Encoded: false,
    ...over,
  };
}

async function convert(event: ApiGatewayRestEvent) {
  return converter.convertFrom(event);
}

describe("opsybots-apigw-v1 (customer-edition C spec 4.3)", () => {
  it("is named for open-next.output.json", () => {
    expect(converter.name).toBe("opsybots-apigw-v1");
  });

  it("writes the TCP source IP into x-opsybots-client-ip", async () => {
    const ev = await convert(restEvent());
    expect(ev.headers["x-opsybots-client-ip"]).toBe("198.51.100.10");
  });

  it("writes an IPv6 source IP", async () => {
    const ev = await convert(
      restEvent({
        requestContext: { path: "/app/fleet", domainName: API_HOST, identity: { sourceIp: "2001:db8::1" } },
      }),
    );
    expect(ev.headers["x-opsybots-client-ip"]).toBe("2001:db8::1");
  });

  // Step 1: everything a client could forge to impersonate an address, a host or CloudFront, or to
  // switch off the auth gate (x-isr plus the preview-mode id, spec 2.4 item 13).
  const FORGED: Record<string, string> = {
    "X-Opsybots-Client-IP": "6.6.6.6",
    "X-Forwarded-Host": "evil.example",
    "CloudFront-Viewer-Address": "6.6.6.6:443",
    "CloudFront-Viewer-Country": "ZZ",
    "X-ISR": "1",
    "x-prerender-revalidate": "the-preview-mode-id",
    "X-Prerender-Revalidate-If-Generated": "1",
    "X-Action-Forwarded": "1",
  };

  it.each([
    ["headers only", { headers: { Host: API_HOST, ...FORGED } }],
    [
      "multiValueHeaders only",
      {
        multiValueHeaders: {
          Host: [API_HOST],
          ...Object.fromEntries(Object.entries(FORGED).map(([k, v]) => [k, [v]])),
        },
      },
    ],
    [
      "both maps",
      {
        headers: { Host: API_HOST, ...FORGED },
        multiValueHeaders: {
          Host: [API_HOST],
          ...Object.fromEntries(Object.entries(FORGED).map(([k, v]) => [k, [v]])),
        },
      },
    ],
  ])("drops every forged header, in any case, from %s", async (_where, over) => {
    const ev = await convert(restEvent(over as Partial<ApiGatewayRestEvent>));
    expect(ev.headers["x-opsybots-client-ip"]).toBe("198.51.100.10");
    for (const name of [
      "x-forwarded-host",
      "cloudfront-viewer-address",
      "cloudfront-viewer-country",
      "x-isr",
      "x-prerender-revalidate",
      "x-prerender-revalidate-if-generated",
      "x-action-forwarded",
    ]) {
      expect(ev.headers[name], name).toBeUndefined();
    }
    expect(ev.url).toBe(`https://${API_HOST}/app/fleet`);
  });

  // Step 2: Host comes from API Gateway, never from whatever the event carried.
  it("takes Host from requestContext.domainName", async () => {
    const ev = await convert(
      restEvent({
        headers: { HOST: "evil.example" },
        multiValueHeaders: { host: ["evil.example"] },
      }),
    );
    expect(ev.headers.host).toBe(API_HOST);
    expect(ev.url).toBe(`https://${API_HOST}/app/fleet`);
  });

  it("keeps the event's own Host when domainName is missing", async () => {
    const ev = await convert(restEvent({ requestContext: { path: "/app/fleet", identity: { sourceIp: "198.51.100.10" } } }));
    expect(ev.headers.host).toBe(API_HOST);
  });

  it("leaves the IP header absent for a missing or malformed source IP, dropping forged headers", async () => {
    for (const identity of [{}, { sourceIp: "not-an-ip" }, { sourceIp: "" }, null]) {
      const ev = await convert(
        restEvent({
          headers: { Host: API_HOST, "X-Opsybots-Client-IP": "6.6.6.6" },
          multiValueHeaders: { Host: [API_HOST], "X-Opsybots-Client-IP": ["6.6.6.6"] },
          requestContext: { path: "/app/fleet", domainName: API_HOST, identity },
        }),
      );
      expect(ev.headers["x-opsybots-client-ip"]).toBeUndefined();
    }
  });

  it("does not throw on an event with no requestContext.identity at all", async () => {
    const ev = await convert(restEvent({ requestContext: { path: "/app/fleet", domainName: API_HOST } }));
    expect(ev.headers["x-opsybots-client-ip"]).toBeUndefined();
  });

  it("does not throw on an event with no requestContext at all, routing on event.path", async () => {
    const ev = await convert(restEvent({ requestContext: undefined }));
    expect(ev.headers["x-opsybots-client-ip"]).toBeUndefined();
    expect(ev.headers.host).toBe(API_HOST);
    expect(ev.rawPath).toBe("/fleet");
  });

  // Step 5: the routed path keeps /app on both install shapes.
  it("routes on requestContext.path for the bare address", async () => {
    const ev = await convert(restEvent());
    expect(ev.rawPath).toBe("/app/fleet");
  });

  it("routes on requestContext.path behind a custom domain mapped at app", async () => {
    const ev = await convert(
      restEvent({
        headers: { Host: DOMAIN },
        multiValueHeaders: { Host: [DOMAIN] },
        requestContext: { path: "/app/fleet", domainName: DOMAIN, identity: { sourceIp: "198.51.100.10" } },
      }),
    );
    expect(ev.rawPath).toBe("/app/fleet");
    expect(ev.url).toBe(`https://${DOMAIN}/app/fleet`);
  });

  it("falls back to event.path when requestContext.path is absent", async () => {
    const ev = await convert(restEvent({ requestContext: { domainName: API_HOST, identity: { sourceIp: "198.51.100.10" } } }));
    expect(ev.rawPath).toBe("/fleet");
  });

  // Step 6: the stage root must never redirect to itself (spec 2.4 item 10).
  it("reaches the stage root as /app, with or without a trailing slash", async () => {
    for (const rcPath of ["/app/", "/app"]) {
      const ev = await convert(
        restEvent({ path: "/", requestContext: { path: rcPath, domainName: API_HOST, identity: { sourceIp: "198.51.100.10" } } }),
      );
      expect(ev.rawPath, rcPath).toBe("/app");
    }
  });

  it("leaves a deeper trailing slash for OpenNext's ordinary redirect", async () => {
    const ev = await convert(
      restEvent({ path: "/fleet/", requestContext: { path: "/app/fleet/", domainName: API_HOST, identity: { sourceIp: "198.51.100.10" } } }),
    );
    expect(ev.rawPath).toBe("/app/fleet/");
  });

  it("never trims a routed path of exactly / to nothing", async () => {
    const ev = await convert(restEvent({ path: "/", requestContext: { domainName: API_HOST, identity: { sourceIp: "198.51.100.10" } } }));
    expect(ev.rawPath).toBe("/");
  });

  // Step 7: dot segments resolved, so the proxy's matcher and the renderer see one path.
  it.each([
    ["/app/login/../fleet", "/app/fleet"],
    ["/app/login/%2e%2e/fleet", "/app/fleet"],
    ["/app/login/%2E%2E/fleet", "/app/fleet"],
    ["/app\\fleet", "/app/fleet"],
  ])("serializes %s to %s", async (rcPath, expected) => {
    const ev = await convert(
      restEvent({ requestContext: { path: rcPath, domainName: API_HOST, identity: { sourceIp: "198.51.100.10" } } }),
    );
    expect(ev.rawPath).toBe(expected);
  });

  it.each(["/app/%2e%2e/appfleet", "/app/../appfleet", "/app/..\\appfleet", "/app/%2e%2e"])(
    "never routes %s outside /app",
    async (rcPath) => {
      const ev = await convert(
        restEvent({ requestContext: { path: rcPath, domainName: API_HOST, identity: { sourceIp: "198.51.100.10" } } }),
      );
      expect(ev.rawPath).toBe("/app/404");
    },
  );

  // Step 4: split Cookie fields joined with "; " (spec 2.4 item 3).
  it("joins split cookie fields with '; ', keeping the one the single-value map would lose", async () => {
    const ev = await convert(
      restEvent({
        headers: { Host: API_HOST, Cookie: "b=2" },
        multiValueHeaders: { Host: [API_HOST], Cookie: ["a=1", "opsybots_refresh_token=r", "b=2"] },
      }),
    );
    expect(ev.headers.cookie).toBe("a=1; opsybots_refresh_token=r; b=2");
  });

  // Spec finding 30: the first of two same-named cookies is the one at the longer path (/app).
  it("keeps the first of two same-named cookies, dropping the shadowing one", async () => {
    const field = "opsybots_id_token=app-path; a=1; opsybots_id_token=root-path";
    const ev = await convert(
      restEvent({ headers: { Host: API_HOST, cookie: field }, multiValueHeaders: { Host: [API_HOST], cookie: [field] } }),
    );
    expect(ev.headers.cookie).toBe("opsybots_id_token=app-path; a=1");
  });

  it("keeps the first of two same-named cookies across split fields", async () => {
    const ev = await convert(
      restEvent({
        headers: { Host: API_HOST },
        multiValueHeaders: { Host: [API_HOST], Cookie: ["opsybots_id_token=app-path; a=1", "opsybots_id_token=root-path"] },
      }),
    );
    expect(ev.headers.cookie).toBe("opsybots_id_token=app-path; a=1");
  });

  it("collects cookie fields from every case of the name", async () => {
    const ev = await convert(
      restEvent({
        headers: { Host: API_HOST },
        multiValueHeaders: { Host: [API_HOST], cookie: ["a=1", "b=2"], Cookie: ["c=3"] },
      }),
    );
    expect(ev.headers.cookie).toBe("a=1; b=2; c=3");
  });

  it("passes one cookie field through unchanged", async () => {
    const ev = await convert(
      restEvent({
        headers: { Host: API_HOST, cookie: "a=1; b=2" },
        multiValueHeaders: { Host: [API_HOST], cookie: ["a=1; b=2"] },
      }),
    );
    expect(ev.headers.cookie).toBe("a=1; b=2");
  });

  it("keeps a base64 body byte-identical", async () => {
    const ev = await convert(restEvent({ httpMethod: "POST", body: "AAEC/w==", isBase64Encoded: true }));
    expect([...(ev.body ?? Buffer.alloc(0))]).toEqual([0, 1, 2, 255]);
  });
});
