// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { SLACK_POST_TIMEOUT_MS } from "@/lib/jobs/limits";
import { isSlackWord } from "./errors";

export type SlackPostResult =
  | { ok: true }
  | { ok: false; kind: "rate-limited" }
  | { ok: false; kind: "message" | "channel" | "temporary"; error: string };

/** How much of an answer is looked at: every word Slack sends is far shorter. */
const ANSWER_CHARS = 100;

/** Lets go of a body nobody will read. Not awaited, so a stuck stream cannot hold the caller. */
function release(body: { cancel(): Promise<void> } | null): void {
  body?.cancel().catch(() => {});
}

/** The start of an answer, or "" when it can't be read, the timeout firing included. */
async function answerStart(res: Response): Promise<string> {
  if (!res.body) return "";
  try {
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let text = "";
    while (text.length < ANSWER_CHARS) {
      const { done, value } = await reader.read();
      if (done) break;
      // Four bytes is the longest UTF-8 character, so a huge chunk is never decoded whole.
      text += decoder.decode(value.subarray(0, ANSWER_CHARS * 4), { stream: true });
    }
    release(reader);
    return text.slice(0, ANSWER_CHARS).trim();
  } catch {
    return "";
  }
}

/**
 * Posts one message to a Slack incoming webhook. Never throws and logs nothing: the URL is a
 * secret, and an error from `fetch` can carry it, so only a known code leaves here.
 *
 * The status alone decides the kind. Slack's word only picks the code, and is dropped unless it is
 * one we know.
 */
export async function postToSlack(
  url: string,
  message: { text: string; blocks?: unknown[] },
  fetchImpl: typeof fetch = fetch,
): Promise<SlackPostResult> {
  let res: Response;
  try {
    res = await fetchImpl(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(message),
      redirect: "error",
      // Covers the body read too: aborting errors the stream.
      signal: AbortSignal.timeout(SLACK_POST_TIMEOUT_MS),
    });
  } catch (e) {
    const timedOut = e instanceof Error && e.name === "TimeoutError";
    return { ok: false, kind: "temporary", error: timedOut ? "timeout" : "network" };
  }
  // Slack has the message, whatever becomes of the body. Calling this a failure would post it twice.
  if (res.ok) {
    release(res.body);
    return { ok: true };
  }
  if (res.status === 429) {
    release(res.body);
    return { ok: false, kind: "rate-limited" };
  }
  const kind =
    res.status === 400
      ? "message"
      : res.status > 400 && res.status < 500
        ? "channel"
        : "temporary";
  const word = await answerStart(res);
  return { ok: false, kind, error: isSlackWord(word) ? word : `http_${res.status}` };
}
