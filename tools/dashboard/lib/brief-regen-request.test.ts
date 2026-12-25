// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  BRIEF_REQUEST_KEY,
  briefRegenLeaseKey,
  briefRequestPayload,
  parseBriefRequest,
} from "./brief-regen-request";

const TENANT = "5f0c2b1e-7a41-4c3b-9d0e-1f2a3b4c5d6e";
const LEASE = "0b6f9c1d-2e3a-4b5c-8d7e-6f5a4b3c2d1e";
const ACCOUNT = "111122223333";
const REQ = { tenantId: TENANT, accountId: ACCOUNT, lease: LEASE };

describe("parseBriefRequest", () => {
  it("round-trips the payload the web tier builds", () => {
    expect(parseBriefRequest(briefRequestPayload(REQ))).toEqual({ ok: true, request: REQ });
  });

  it("returns null (run the pass) when the event is not a brief request", () => {
    expect(parseBriefRequest(undefined)).toBeNull();
    expect(parseBriefRequest(null)).toBeNull();
    expect(parseBriefRequest("x")).toBeNull();
    expect(parseBriefRequest([])).toBeNull();
    expect(parseBriefRequest({})).toBeNull();
    expect(parseBriefRequest({ opsybotsInject: { throw: true } })).toBeNull();
  });

  it("returns null for a scheduled EventBridge event, even one that somehow carries the key", () => {
    expect(parseBriefRequest({ source: "aws.events", "detail-type": "Scheduled Event" })).toBeNull();
    expect(parseBriefRequest({ source: "aws.events", [BRIEF_REQUEST_KEY]: REQ })).toBeNull();
  });

  it("REFUSES (never null) a payload that names the key but is malformed, so it can never run a pass", () => {
    const cases: Array<[unknown, string]> = [
      [{ [BRIEF_REQUEST_KEY]: REQ, opsybotsInject: { throw: true } }, "extra_top_level_keys"],
      [{ [BRIEF_REQUEST_KEY]: null }, "bad_shape"],
      [{ [BRIEF_REQUEST_KEY]: [] }, "bad_shape"],
      [{ [BRIEF_REQUEST_KEY]: {} }, "bad_shape"],
      [{ [BRIEF_REQUEST_KEY]: { ...REQ, extra: 1 } }, "bad_shape"],
      [{ [BRIEF_REQUEST_KEY]: { accountId: ACCOUNT, lease: LEASE } }, "bad_shape"],
      [{ [BRIEF_REQUEST_KEY]: { ...REQ, tenantId: "t-1" } }, "bad_tenant_id"],
      [{ [BRIEF_REQUEST_KEY]: { ...REQ, accountId: "12345" } }, "bad_account_id"],
      [{ [BRIEF_REQUEST_KEY]: { ...REQ, accountId: 111122223333 } }, "bad_account_id"],
      [{ [BRIEF_REQUEST_KEY]: { ...REQ, lease: "not-a-uuid" } }, "bad_lease"],
    ];
    for (const [event, reason] of cases) {
      expect(parseBriefRequest(event), JSON.stringify(event)).toEqual({ ok: false, reason });
    }
  });
});

describe("briefRegenLeaseKey", () => {
  it("is one key per account, with no week in it, so job_leases stays bounded", () => {
    expect(briefRegenLeaseKey(TENANT, ACCOUNT)).toBe(`brief-regen:${TENANT}:${ACCOUNT}`);
  });
});
