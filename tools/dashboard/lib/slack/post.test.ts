// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, afterEach } from "vitest";
import { postToSlack } from "./post";
import { SLACK_POST_TIMEOUT_MS } from "@/lib/jobs/limits";

const URL_ONE = "https://hooks.slack.com/services/example/one";
const MESSAGE = { text: "hello", blocks: [{ type: "divider" }] };

const answering = (status: number, body: BodyInit | null = "ok") =>
  vi.fn<typeof fetch>(async () => new Response(body, { status }));
const rejecting = (reason: unknown) => vi.fn<typeof fetch>(async () => Promise.reject(reason));
const post = (fake: typeof fetch) => postToSlack(URL_ONE, MESSAGE, fake);

const brokenBody = () =>
  new ReadableStream<Uint8Array>({
    pull(c) {
      c.error(new Error("connection reset"));
    },
  });

afterEach(() => vi.restoreAllMocks());

describe("postToSlack", () => {
  it("posts the message as JSON, refusing redirects, with a timeout signal", async () => {
    const signal = new AbortController().signal;
    const timeout = vi.spyOn(AbortSignal, "timeout").mockReturnValue(signal);
    const fake = answering(200);
    await post(fake);
    expect(timeout).toHaveBeenCalledWith(SLACK_POST_TIMEOUT_MS);
    expect(fake).toHaveBeenCalledTimes(1);
    const [url, init] = fake.mock.calls[0]!;
    expect(url).toBe(URL_ONE);
    expect(init).toMatchObject({
      method: "POST",
      headers: { "content-type": "application/json" },
      redirect: "error",
    });
    expect(init?.signal).toBe(signal);
    expect(JSON.parse(init?.body as string)).toEqual(MESSAGE);
  });

  it.each([200, 204])("takes %i as sent", async (status) => {
    expect(await post(answering(status, null))).toEqual({ ok: true });
  });

  it("takes a 2xx as sent without reading the body", async () => {
    const body = brokenBody();
    const getReader = vi.spyOn(body, "getReader");
    expect(await post(answering(200, body))).toEqual({ ok: true });
    expect(getReader).not.toHaveBeenCalled();
  });

  it("takes a 2xx as sent when the body never ends, and releases it", async () => {
    const cancel = vi.fn();
    expect(await post(answering(200, new ReadableStream({ cancel })))).toEqual({ ok: true });
    expect(cancel).toHaveBeenCalled();
  });

  it("says rate-limited on 429", async () => {
    expect(await post(answering(429, "rate_limited"))).toEqual({ ok: false, kind: "rate-limited" });
  });

  it.each([
    [400, "invalid_payload", "message", "invalid_payload"],
    [404, "no_service", "channel", "no_service"],
    [410, "channel_is_archived", "channel", "channel_is_archived"],
    [403, "action_prohibited", "channel", "action_prohibited"],
    [404, "  no_service\n", "channel", "no_service"],
    [403, "<!DOCTYPE html><html><body>Forbidden</body></html>", "channel", "http_403"],
    [404, "something_new", "channel", "http_404"],
    [401, "", "channel", "http_401"],
    [400, "", "message", "http_400"],
    [503, "Service Unavailable", "temporary", "http_503"],
    [302, "", "temporary", "http_302"],
  ] as const)("reads %i %j as %s, %s", async (status, body, kind, error) => {
    expect(await post(answering(status, body))).toEqual({ ok: false, kind, error });
  });

  it("gives http_<status> when the body is missing", async () => {
    expect(await post(answering(404, null))).toEqual({
      ok: false,
      kind: "channel",
      error: "http_404",
    });
  });

  it("keeps the status's kind when the body can't be read", async () => {
    expect(await post(answering(404, brokenBody()))).toEqual({
      ok: false,
      kind: "channel",
      error: "http_404",
    });
  });

  it("keeps the status's kind when the timeout fires while reading the body", async () => {
    const timer = new AbortController();
    vi.spyOn(AbortSignal, "timeout").mockReturnValue(timer.signal);
    // As the real fetch does: aborting the signal errors the body being read.
    const fake = vi.fn<typeof fetch>(async (_url, init) => {
      const body = new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(new TextEncoder().encode("no_service"));
          init!.signal!.addEventListener("abort", () => c.error(init!.signal!.reason));
        },
      });
      setTimeout(() => timer.abort(new DOMException("timed out", "TimeoutError")), 0);
      return new Response(body, { status: 503 });
    });
    expect(await post(fake)).toEqual({ ok: false, kind: "temporary", error: "http_503" });
  });

  it("stops reading a long body and releases the rest", async () => {
    let pulls = 0;
    const cancel = vi.fn();
    const endless = new ReadableStream<Uint8Array>({
      pull(c) {
        // Ends eventually, so a reader with no limit fails the test instead of hanging it.
        if (++pulls > 1000) c.close();
        else c.enqueue(new TextEncoder().encode("x".repeat(40)));
      },
      cancel,
    });
    expect(await post(answering(403, endless))).toEqual({
      ok: false,
      kind: "channel",
      error: "http_403",
    });
    expect(pulls).toBeLessThan(10);
    expect(cancel).toHaveBeenCalled();
  });

  it("reads a word that arrives in pieces", async () => {
    const pieces = new ReadableStream<Uint8Array>({
      start(c) {
        for (const piece of ["no_", "serv", "ice"]) c.enqueue(new TextEncoder().encode(piece));
        c.close();
      },
    });
    expect(await post(answering(404, pieces))).toEqual({
      ok: false,
      kind: "channel",
      error: "no_service",
    });
  });

  it("looks at no more than the first 100 characters", async () => {
    const body = `no_service${" ".repeat(90)}and more`;
    expect(await post(answering(404, body))).toEqual({
      ok: false,
      kind: "channel",
      error: "no_service",
    });
  });

  it.each([
    ["a timeout", new DOMException(`timed out: ${URL_ONE}`, "TimeoutError"), "timeout"],
    ["another failure", new TypeError(`fetch failed: ${URL_ONE}`), "network"],
    ["no reason at all", null, "network"],
  ])("calls %s temporary", async (_name, reason, error) => {
    expect(await post(rejecting(reason))).toEqual({ ok: false, kind: "temporary", error });
  });

  it("puts the URL in no result and no console output", async () => {
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation(() => {}),
    );
    const fakes = [
      answering(200),
      answering(429),
      answering(404, URL_ONE),
      answering(500, URL_ONE),
      rejecting(new TypeError(`fetch failed: ${URL_ONE}`)),
    ];
    for (const fake of fakes) {
      expect(JSON.stringify(await post(fake))).not.toContain("hooks.slack.com");
    }
    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
  });
});
