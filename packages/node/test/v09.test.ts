// reguard 0.9: the visitor id on verdicts, the visitors API client, webhook verification, test helpers.
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { reguard, reguardApi, ReguardApiError, ReguardWebhookError, verifyWebhook } from "../src/index.js";
import { reguardFetch } from "../src/fetch.js";
import { claim, signWebhook, testKey, verdictCookie } from "../src/testing.js";

const key = testKey("shop");
const VID = "vis_AbCdEfGhIjKlMnOpQrStUv";

function recorder(answer: (url: string) => { status: number; body: unknown }) {
  const calls: Array<{ url: string; auth: string | null }> = [];
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, auth: new Headers(init?.headers).get("authorization") });
    const a = answer(url);
    return new Response(JSON.stringify(a.body), { status: a.status, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  return { calls, fetchImpl };
}

describe("visitor ids on verdicts", () => {
  const servers: Array<ReturnType<typeof createServer>> = [];
  afterEach(() => servers.splice(0).forEach((s) => s.close()));

  async function serve(cookie: string) {
    const mw = reguard({ key, logger: false, collect: { requests: false } });
    const server = createServer((req: IncomingMessage, res: ServerResponse) =>
      mw(req as never, res, () => {
        const v = (req as { reguard?: { visitor: string | null; source: string } | null }).reguard;
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ visitor: v?.visitor ?? null, source: v?.source ?? null }));
      }),
    );
    servers.push(server);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const res = await fetch(`http://127.0.0.1:${(server.address() as AddressInfo).port}/api/x`, { headers: { cookie } });
    await mw.close();
    return res.json();
  }

  it("reads the visitor from the signed verdict, and null from an older one", async () => {
    expect(await serve(await verdictCookie(key, { visitor: VID }))).toEqual({ visitor: VID, source: "browser" });
    expect(await serve(await verdictCookie(key))).toEqual({ visitor: null, source: "browser" });
  });

  it("names the visitor on server-pushed verdicts too (fetch runtimes)", async () => {
    const replies = recorder((url) => (url.endsWith("/_s/v1/server") ? { status: 200, body: { flagged: { sessions: [{ sid: "s_lifted_session_x", claims: [claim("rea")], vid: VID }] } } } : { status: 404, body: {} }));
    const rg = reguardFetch({ key, fetch: replies.fetchImpl, logger: false });
    const req = new Request("https://shop.example/api/items", { headers: { cookie: "_s=s_lifted_session_x" } });
    await rg.handle(req);
    rg.record(req, Response.json({}));
    for (let i = 0; i < 50 && !replies.calls.length; i++) {
      await new Promise((r) => setTimeout(r, 10));
      await rg.flush();
    }
    const next = new Request("https://shop.example/api/items", { headers: { cookie: "_s=s_lifted_session_x" } });
    await rg.handle(next);
    expect(await rg.verdict(next)).toMatchObject({ visitor: VID, source: "server", claims: [claim("rea")] });
  });
});

describe("reguardApi", () => {
  it("looks a visitor up and reads the event feed with the site key", async () => {
    const r = recorder((url) =>
      url.includes("/v1/visitors/") ? { status: 200, body: { visitor: { id: VID, caught: true } } } : { status: 200, body: { events: [], next: "evt_7", hasMore: false } },
    );
    const api = reguardApi({ key, fetch: r.fetchImpl, collector: "https://collector.test/_s/" });
    expect(await api.visitor(VID)).toEqual({ id: VID, caught: true });
    expect(await api.events({ after: "evt_6", limit: 10, types: ["visitor.caught", "visitor.returned"] })).toEqual({ events: [], next: "evt_7", hasMore: false });
    expect(await api.events()).toMatchObject({ next: "evt_7" });
    expect(r.calls).toEqual([
      { url: `https://collector.test/v1/visitors/${VID}`, auth: `Bearer ${key}` },
      { url: "https://collector.test/v1/events?after=evt_6&limit=10&type=visitor.caught%2Cvisitor.returned", auth: `Bearer ${key}` },
      { url: "https://collector.test/v1/events", auth: `Bearer ${key}` },
    ]);
  });

  it("refuses what isn't a visitor id before calling, and reports the API's errors", async () => {
    const r = recorder(() => ({ status: 401, body: { error: "That site key isn't valid (rotated, or for another site)." } }));
    const api = reguardApi({ key, fetch: r.fetchImpl });
    await expect(api.visitor("_s-cookie-value")).rejects.toMatchObject({ name: "ReguardApiError", status: 400 });
    expect(r.calls).toHaveLength(0);
    await expect(api.visitor(VID)).rejects.toMatchObject({ status: 401, message: expect.stringContaining("rotated") });
    await expect(reguardApi({ key: "", fetch: r.fetchImpl }).events()).rejects.toBeInstanceOf(ReguardApiError);
    expect(() => reguardApi({ key: "nope nope" })).toThrow(TypeError);
    // A typo in REGUARD_KEY never stops the app from starting: calls say what's wrong instead.
    process.env.REGUARD_KEY = "nope nope";
    try {
      await expect(reguardApi({ fetch: r.fetchImpl }).visitor(VID)).rejects.toMatchObject({ status: 0, message: expect.stringContaining("isn't a site key") });
    } finally {
      delete process.env.REGUARD_KEY;
    }
    // A body that isn't an object, and a null limit, are handled.
    const odd = recorder(() => ({ status: 503, body: null }));
    await expect(reguardApi({ key, fetch: odd.fetchImpl }).events({ limit: null as never })).rejects.toMatchObject({ status: 503 });
    expect(odd.calls[0]!.url).not.toContain("limit");
  });

  it("is on the middleware too, and says so when Reguard is off", async () => {
    const r = recorder(() => ({ status: 200, body: { visitor: { id: VID, caught: false } } }));
    const mw = reguard({ key, fetch: r.fetchImpl, logger: false, collect: { requests: false } });
    expect(await mw.visitor(VID)).toEqual({ id: VID, caught: false });
    await mw.close();
    const off = reguard({ key: undefined, logger: false });
    await expect(off.visitor(VID)).rejects.toMatchObject({ message: expect.stringContaining("no valid REGUARD_KEY") });
  });
});

describe("verifyWebhook", () => {
  const event = { id: "evt_1", type: "visitor.caught", created: 1_800_000_000, site: "shop", data: { visitor: { id: VID } } };
  const body = JSON.stringify(event);

  it("returns the event when the signature checks out", async () => {
    const sig = await signWebhook("whsec_test", body);
    expect(await verifyWebhook(body, sig, "whsec_test")).toEqual(event);
    expect(await verifyWebhook(new TextEncoder().encode(body), [sig], "whsec_test")).toEqual(event);
    process.env.REGUARD_WEBHOOK_SECRET = "whsec_env";
    try {
      expect(await verifyWebhook(body, await signWebhook("whsec_env", body))).toEqual(event);
    } finally {
      delete process.env.REGUARD_WEBHOOK_SECRET;
    }
  });

  it("refuses a tampered, replayed or unsigned delivery, and a body that isn't an event", async () => {
    const sig = await signWebhook("whsec_test", body, { timestamp: 1_800_000_000 });
    await expect(verifyWebhook(body.replace("evt_1", "evt_2"), sig, "whsec_test", { now: 1_800_000_000 })).rejects.toMatchObject({ code: "bad_signature" });
    await expect(verifyWebhook(body, sig, "whsec_test", { now: 1_800_000_000 + 301 })).rejects.toMatchObject({ code: "expired" });
    await expect(verifyWebhook(body, undefined, "whsec_test")).rejects.toBeInstanceOf(ReguardWebhookError);
    await expect(verifyWebhook(body, sig)).rejects.toMatchObject({ code: "missing_secret" });
    // Parsed JSON (a body parser ran first) gets a clear message, not a byte-level error.
    await expect(verifyWebhook({ id: "evt_1" } as never, sig, "whsec_test")).rejects.toThrow(/raw request body/);
    const text = "not json";
    await expect(verifyWebhook(text, await signWebhook("whsec_test", text), "whsec_test")).rejects.toMatchObject({ code: "bad_payload" });
  });
});
