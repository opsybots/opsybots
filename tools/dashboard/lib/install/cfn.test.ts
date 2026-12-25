// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { createServer, request as httpRequest, type IncomingHttpHeaders } from "node:http";
import { inspect } from "node:util";
import type { AddressInfo } from "node:net";
import {
  ANSWER_ATTEMPTS,
  ANSWER_BACKOFF_TOTAL_MS,
  ANSWER_TIMEOUT_MS,
  EMPTY_REASON,
  REASON_MAX,
  SUCCESS,
  WATCHDOG_MARGIN_MS,
  failed,
  failedFromError,
  isRollingBack,
  readStack,
  putResponse,
  responseBody,
  serve,
  type CfnEvent,
  type CfnOutcome,
} from "./cfn";

const EVENT: CfnEvent = {
  RequestType: "Create",
  ResponseURL: "https://cloudformation-custom-resource-response.example.invalid/x?X-Amz-Signature=1",
  StackId: "arn:aws:cloudformation:us-east-1:111122223333:stack/opsybots-dashboard/abc",
  RequestId: "req-1",
  ResourceType: "Custom::OpsybotsPrepare",
  LogicalResourceId: "Prepare",
  ResourceProperties: { ServiceToken: "arn:x", Version: "v0.38.0" },
};
const CONTEXT = { logStreamName: "2026/10/13/[$LATEST]abc", getRemainingTimeInMillis: () => 900_000 };
const noSleep = async () => {};
// Typed with both parameters, so a test can read the body a call sent.
const okPut = () => vi.fn(async (_url: string, _body: string) => 200);

describe("responseBody", () => {
  it("answers SUCCESS with the constant physical id and the data", () => {
    const body = JSON.parse(responseBody(EVENT, "opsybots-prepare", { status: "SUCCESS", data: { Key: "k" } }, "s"));
    expect(body).toEqual({
      Status: "SUCCESS",
      Reason: "See CloudWatch log stream s",
      PhysicalResourceId: "opsybots-prepare",
      StackId: EVENT.StackId,
      RequestId: "req-1",
      LogicalResourceId: "Prepare",
      Data: { Key: "k" },
    });
  });

  it("marks NoEcho data so CloudFormation never shows it", () => {
    const body = JSON.parse(responseBody(EVENT, "id", { status: "SUCCESS", data: { Key: "k" }, noEcho: true }, "s"));
    expect(body.NoEcho).toBe(true);
  });

  it("answers FAILED with the reason the customer reads, cut to fit CloudFormation's limit", () => {
    const body = JSON.parse(responseBody(EVENT, "id", failed("x".repeat(5000)), "s"));
    expect(body.Status).toBe("FAILED");
    expect(body.Reason).toBe(`${"x".repeat(REASON_MAX - 3)}...`);
    expect(body.Reason.length).toBe(REASON_MAX);
    expect(Buffer.byteLength(body.Reason)).toBe(REASON_MAX);
    expect(body.Data).toBeUndefined();
  });

  const reasonOfBody = (reason: string): string => JSON.parse(responseBody(EVENT, "id", failed(reason), "s")).Reason;

  it("leaves a Reason at or under the byte budget alone", () => {
    expect(reasonOfBody("x".repeat(REASON_MAX))).toBe("x".repeat(REASON_MAX));
    // 500 two-byte characters are exactly 1000 bytes: at the budget, so not cut.
    expect(reasonOfBody("\u00e9".repeat(500))).toBe("\u00e9".repeat(500));
  });

  it("cuts a Reason of two-byte characters to the byte budget, never splitting one", () => {
    const reason = reasonOfBody("\u00e9".repeat(600));
    expect(Buffer.byteLength(reason)).toBeLessThanOrEqual(REASON_MAX);
    expect(reason.endsWith("...")).toBe(true);
    expect(reason).not.toContain("\ufffd");
    // As much as fits: 498 characters (996 bytes) and the three-byte marker.
    expect(reason).toBe(`${"\u00e9".repeat(498)}...`);
  });

  it("cuts a Reason of surrogate pairs to the byte budget, keeping each pair whole", () => {
    const emoji = "\u{1F600}";
    const reason = reasonOfBody(emoji.repeat(600));
    expect(Buffer.byteLength(reason)).toBeLessThanOrEqual(REASON_MAX);
    expect(reason.endsWith("...")).toBe(true);
    expect(reason).not.toContain("\ufffd");
    expect(reason).toBe(`${emoji.repeat(249)}...`);
  });

  it("keeps the budget for a Reason that mixes one-, two- and four-byte characters", () => {
    const reason = reasonOfBody("a\u00e9\u{1F600}".repeat(400));
    expect(Buffer.byteLength(reason)).toBeLessThanOrEqual(REASON_MAX);
    expect(reason.endsWith("...")).toBe(true);
    expect(reason).not.toContain("\ufffd");
  });
});

describe("putResponse", () => {
  it("PUTs the body with the EMPTY Content-Type the URL was signed with", async () => {
    let seen: { method?: string; headers?: IncomingHttpHeaders; body?: string } = {};
    const server = createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        seen = { method: req.method, headers: req.headers, body };
        res.end();
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    try {
      const { port } = server.address() as AddressInfo;
      const status = await putResponse(httpRequest)(`http://127.0.0.1:${port}/r?sig=1`, '{"a":1}');
      expect(status).toBe(200);
      expect(seen.method).toBe("PUT");
      expect(seen.headers?.["content-type"]).toBe("");
      expect(seen.headers?.["content-length"]).toBe("7");
      expect(seen.body).toBe('{"a":1}');
    } finally {
      server.close();
    }
  });
});

describe("putResponse timeout", () => {
  it("destroys a request that has not answered within ANSWER_TIMEOUT_MS", async () => {
    const setTimeout = vi.fn();
    const destroy = vi.fn();
    const fake = {
      setTimeout,
      destroy,
      on: vi.fn(),
      end: vi.fn(),
    };
    const request = vi.fn(() => fake) as never;
    void putResponse(request)("https://example.invalid/r", "{}");
    expect(setTimeout).toHaveBeenCalledWith(ANSWER_TIMEOUT_MS, expect.any(Function));
    (setTimeout.mock.calls[0]![1] as () => void)();
    expect(destroy).toHaveBeenCalledWith(expect.objectContaining({ message: "the CloudFormation response timed out" }));
  });
});

describe("serve", () => {
  it("answers once with the work's outcome", async () => {
    const put = okPut();
    const outcome = await serve(EVENT, CONTEXT, "opsybots-prepare", async () => SUCCESS, { put, log: () => {}, sleep: noSleep });
    expect(outcome).toEqual(SUCCESS);
    expect(put).toHaveBeenCalledTimes(1);
    expect(JSON.parse(put.mock.calls[0]![1] as string).Status).toBe("SUCCESS");
  });

  it("turns a throw into FAILED carrying the error's message, and still answers", async () => {
    const put = okPut();
    const outcome = await serve(EVENT, CONTEXT, "id", async () => {
      throw new Error("migration 0042 failed at statement 3: boom");
    }, { put, log: () => {}, sleep: noSleep });
    expect(outcome).toEqual(failed("migration 0042 failed at statement 3: boom"));
    expect(JSON.parse(put.mock.calls[0]![1] as string).Reason).toBe("migration 0042 failed at statement 3: boom");
  });

  it("turns a synchronous throw into FAILED too", async () => {
    const put = okPut();
    const outcome = await serve(EVENT, CONTEXT, "id", () => {
      throw new Error("sync");
    }, { put, log: () => {}, sleep: noSleep });
    expect(outcome.status).toBe("FAILED");
    expect(put).toHaveBeenCalledTimes(1);
  });

  it("gives a thrown error with no message a Reason the customer can act on", async () => {
    for (const thrown of [new Error(""), new Error("   "), { code: "X" }, undefined]) {
      const put = okPut();
      const outcome = await serve(EVENT, CONTEXT, "id", async () => {
        throw thrown;
      }, { put, log: () => {}, sleep: noSleep });
      expect(outcome).toEqual(failed("The install step failed without a message; see the install function's log group."));
      expect(JSON.parse(put.mock.calls[0]![1] as string).Reason).toBe(EMPTY_REASON);
    }
  });

  it("logs the thrown value when its error has no message, since the Reason sends the customer to the log", async () => {
    const log = vi.fn();
    const outcome = await serve(EVENT, CONTEXT, "id", async () => {
      throw { code: 42 };
    }, { put: okPut(), log, sleep: noSleep });
    expect(outcome).toEqual(failed(EMPTY_REASON));
    const lines = log.mock.calls.map(([m]) => String(m));
    expect(lines.some((m) => m.includes("code: 42"))).toBe(true);
    expect(lines.some((m) => m.includes(`FAILED: ${EMPTY_REASON}`))).toBe(true);
  });

  it("logs nothing extra for an error that has a message (serve's outcome line already carries it)", async () => {
    const log = vi.fn();
    await serve(EVENT, CONTEXT, "id", async () => {
      throw new Error("boom");
    }, { put: okPut(), log, sleep: noSleep });
    expect(log.mock.calls.map(([m]) => String(m))).toEqual(["Custom::OpsybotsPrepare Create: FAILED: boom"]);
  });

  it("answers FAILED from the watchdog before the function's timeout when the work hangs", async () => {
    const put = okPut();
    const context = { ...CONTEXT, getRemainingTimeInMillis: () => WATCHDOG_MARGIN_MS + 30 };
    const outcome = await serve(EVENT, context, "id", () => new Promise<CfnOutcome>(() => {}), { put, log: () => {}, sleep: noSleep });
    expect(outcome.status).toBe("FAILED");
    expect(outcome.status === "FAILED" && outcome.reason).toContain("did not finish");
    expect(outcome.status === "FAILED" && outcome.reason).toMatch(/then create the stack again\.$/);
    expect(put).toHaveBeenCalledTimes(1);
  });

  it("ends the watchdog's Reason with the instruction that fits the request", async () => {
    const context = { ...CONTEXT, getRemainingTimeInMillis: () => WATCHDOG_MARGIN_MS + 30 };
    const endings = { Create: "then create the stack again.", Update: "then update the stack again.", Delete: "then delete the stack again." };
    for (const [requestType, ending] of Object.entries(endings)) {
      const outcome = await serve({ ...EVENT, RequestType: requestType as CfnEvent["RequestType"] }, context, "id", () => new Promise<CfnOutcome>(() => {}), {
        put: okPut(),
        log: () => {},
        sleep: noSleep,
      });
      expect(outcome.status === "FAILED" && outcome.reason.endsWith(ending)).toBe(true);
    }
  });

  // Four attempts of ANSWER_TIMEOUT_MS plus the backoff between them must fit in the time the
  // watchdog leaves, or the function times out before the last attempt answers.
  it("answers within the margin the watchdog leaves, even when every attempt times out", () => {
    expect(ANSWER_ATTEMPTS * ANSWER_TIMEOUT_MS + ANSWER_BACKOFF_TOTAL_MS).toBeLessThan(WATCHDOG_MARGIN_MS);
  });

  it("backs off by exactly ANSWER_BACKOFF_TOTAL_MS across a fully failing answer", async () => {
    const pauses: number[] = [];
    const never = vi.fn(async () => 500);
    await expect(
      serve(EVENT, CONTEXT, "id", async () => SUCCESS, { put: never, log: () => {}, sleep: async (ms) => void pauses.push(ms) }),
    ).rejects.toThrow("could not answer CloudFormation");
    expect(never).toHaveBeenCalledTimes(ANSWER_ATTEMPTS);
    expect(pauses.reduce((a, b) => a + b, 0)).toBe(ANSWER_BACKOFF_TOTAL_MS);
  });

  it("retries a failed answer, then gives up loudly", async () => {
    const put = vi.fn().mockRejectedValueOnce(new Error("ECONNRESET")).mockResolvedValueOnce(503).mockResolvedValueOnce(200);
    await serve(EVENT, CONTEXT, "id", async () => SUCCESS, { put, log: () => {}, sleep: noSleep });
    expect(put).toHaveBeenCalledTimes(3);
    const never = vi.fn(async () => 500);
    await expect(serve(EVENT, CONTEXT, "id", async () => SUCCESS, { put: never, log: () => {}, sleep: noSleep })).rejects.toThrow(
      "could not answer CloudFormation: HTTP 500",
    );
  });

  it("aborts the work's signal when the watchdog answers", async () => {
    const put = okPut();
    const seen: { signal?: AbortSignal } = {};
    const context = { ...CONTEXT, getRemainingTimeInMillis: () => WATCHDOG_MARGIN_MS + 30 };
    await serve(
      EVENT,
      context,
      "id",
      (signal) => {
        seen.signal = signal;
        return new Promise<CfnOutcome>(() => {});
      },
      { put, log: () => {}, sleep: noSleep },
    );
    expect(seen.signal?.aborted).toBe(true);
  });

  it("leaves the signal alone when the work finishes", async () => {
    const seen: { signal?: AbortSignal } = {};
    await serve(
      EVENT,
      CONTEXT,
      "id",
      async (signal) => {
        seen.signal = signal;
        return SUCCESS;
      },
      { put: okPut(), log: () => {}, sleep: noSleep },
    );
    expect(seen.signal?.aborted).toBe(false);
  });
});

// Review Focus 1: a rollback that arrives while DescribeStacks is throttled.
describe("readStack and isRollingBack", () => {
  const opts = { attempts: 5, delayMs: 1, sleep: noSleep };
  const at = (status: string) => ({ status, parameters: {} });

  it("is true only during UPDATE_ROLLBACK_IN_PROGRESS", () => {
    expect(isRollingBack(at("UPDATE_ROLLBACK_IN_PROGRESS"))).toBe(true);
    expect(isRollingBack(at("UPDATE_IN_PROGRESS"))).toBe(false);
    expect(isRollingBack(at("UPDATE_COMPLETE_CLEANUP_IN_PROGRESS"))).toBe(false);
  });

  it("retries a throttled or failing read and still sees the rollback", async () => {
    const read = vi
      .fn()
      .mockRejectedValueOnce(Object.assign(new Error("Rate exceeded"), { name: "Throttling" }))
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(at("UPDATE_ROLLBACK_IN_PROGRESS"));
    expect(isRollingBack(await readStack("s", read, opts))).toBe(true);
    expect(read).toHaveBeenCalledTimes(3);
  });

  it("fails loudly, never guessing, when the status cannot be read at all", async () => {
    const read = vi.fn().mockRejectedValue(new Error("Rate exceeded"));
    await expect(readStack("s", read, opts)).rejects.toThrow(/Could not read this stack's status.*Rate exceeded/);
    expect(read).toHaveBeenCalledTimes(5);
  });

  it("carries the last underlying error as the thrown error's cause", async () => {
    const first = new Error("first");
    const last = new Error("User: arn:aws:sts::123456789012:assumed-role/x/y is not authorized to perform: cloudformation:DescribeStacks");
    const read = vi.fn().mockRejectedValueOnce(first).mockRejectedValueOnce(last);
    const thrown = await readStack("s", read, { attempts: 2, delayMs: 0, sleep: noSleep }).catch((e: unknown) => e);
    expect(thrown).toBeInstanceOf(Error);
    expect((thrown as Error).cause).toBe(last);
    // The message is unchanged: the Update path relies on it.
    expect((thrown as Error).message).toBe(
      `Could not read this stack's status to tell an update from a rollback (${last.message}). Nothing was changed. ` +
        "If the stack is rolling back, continue the rollback once DescribeStacks answers again.",
    );
  });

  it("carries an error of its own as the cause when DescribeStacks returned no status", async () => {
    const thrown = await readStack("s", async () => undefined, { attempts: 2, delayMs: 0, sleep: noSleep }).catch((e: unknown) => e);
    expect(((thrown as Error).cause as Error).message).toBe("DescribeStacks returned no status");
  });
});

describe("failedFromError", () => {
  it("answers FAILED with the error's message and logs nothing", () => {
    const log = vi.fn();
    expect(failedFromError(new Error("boom"), log)).toEqual(failed("boom"));
    expect(failedFromError("plain string", log)).toEqual(failed("plain string"));
    expect(failedFromError({ message: "from an object" }, log)).toEqual(failed("from an object"));
    expect(log).not.toHaveBeenCalled();
  });

  it("answers EMPTY_REASON and logs the inspected value when there is no message to read", () => {
    for (const thrown of [new Error(""), new Error("   "), { code: 42 }, undefined, ""]) {
      const log = vi.fn();
      expect(failedFromError(thrown, log)).toEqual(failed(EMPTY_REASON));
      expect(log).toHaveBeenCalledTimes(1);
      expect(String(log.mock.calls[0]![0])).toContain(inspect(thrown));
    }
    const log = vi.fn();
    failedFromError({ code: 42 }, log);
    expect(String(log.mock.calls[0]![0])).toContain("code: 42");
  });

  it("still answers FAILED when writing the log line throws", () => {
    const log = vi.fn(() => {
      throw new Error("log stream closed");
    });
    expect(failedFromError(new Error(""), log)).toEqual(failed(EMPTY_REASON));
    expect(log).toHaveBeenCalledTimes(1);
  });
});
