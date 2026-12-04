// reguard/fetch and reguard/fastify, without either framework installed: plain Request/Response for
// the fetch adapter, and a stand-in with Fastify's plugin surface (raw Node request and response).
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import fastifyPlugin from "../src/fastify.js";
import { reguardFetch } from "../src/fetch.js";
import { claim, testKey, verdictCookie } from "../src/testing.js";

const key = testKey("shop");
const sent: Array<{ url: string; body: string }> = [];
const fakeFetch = (async (input: string | URL | Request, init?: RequestInit) => {
  sent.push({ url: String(input), body: typeof init?.body === "string" ? init.body : "" });
  if (String(input).endsWith("/_s/v1/server")) return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
  return new Response("/* sdk */", { status: 200, headers: { "content-type": "text/javascript", "set-cookie": "_s=x; Path=/" } });
}) as typeof fetch;

describe("reguard/fetch", () => {
  const app = async (request: Request) => (new URL(request.url).pathname.startsWith("/api/") ? Response.json({ ok: true }) : new Response("<html><head></head></html>", { headers: { "content-type": "text/html" } }));

  it("serves /_s/*, denies source maps, blocks flagged visitors, and lets the rest through to the handler", async () => {
    const rg = reguardFetch({ key, block: true, fetch: fakeFetch, logger: false, collect: { requests: false } });
    const handler = rg.wrap(app);
    const sdk = await handler(new Request("https://shop.example/_s/sdk.js"));
    expect(await sdk.text()).toBe("/* sdk */");
    expect(sdk.headers.get("set-cookie")).toBe("_s=x; Path=/");
    expect((await handler(new Request("https://shop.example/app.js%2Emap"))).status).toBe(404);
    const blocked = await handler(new Request("https://shop.example/api/items", { headers: { cookie: await verdictCookie(key, { claims: [claim("rea")] }) } }));
    expect(blocked.status).toBe(429);
    expect(await blocked.json()).toMatchObject({ code: "reguard.blocked" });
    const req = new Request("https://shop.example/api/items", { headers: { cookie: await verdictCookie(key) } });
    expect((await handler(req)).status).toBe(200);
    expect(await rg.verdict(req)).toMatchObject({ source: "browser", claims: [] });
  });

  it("dry run: decides and reports, the handler answers; summaries go out through waitUntil", async () => {
    sent.length = 0;
    const waits: Array<Promise<unknown>> = [];
    const blocks: string[] = [];
    const rg = reguardFetch({ key, block: { dryRun: true, onBlock: (d) => blocks.push(d.reason) }, fetch: fakeFetch, logger: false });
    const handler = rg.wrap(async (request: Request, _env: unknown, _ctx: { waitUntil(p: Promise<unknown>): void }) => {
      const d = rg.decision(request);
      return Response.json({ decision: d?.reason ?? null });
    });
    const res = await handler(new Request("https://shop.example/api/items", { headers: { cookie: await verdictCookie(key, { claims: [claim("rea")] }) } }), {}, { waitUntil: (p) => void waits.push(p) });
    expect(await res.json()).toEqual({ decision: "flagged" });
    expect(blocks).toEqual(["flagged"]);
    for (let i = 0; i < 50 && !waits.length; i++) await new Promise((r) => setTimeout(r, 10));
    await Promise.all(waits);
    const batch = sent.find((x) => x.url.endsWith("/_s/v1/server"));
    expect(batch?.body).toContain('"decision":{"reason":"flagged","dryRun":true}');
  });

  it("works where Workers are strict: no timer until the first summary, and waitUntil called on its own context", async () => {
    const intervals: unknown[] = [];
    const realSetInterval = globalThis.setInterval;
    globalThis.setInterval = ((...a: Parameters<typeof setInterval>) => {
      intervals.push(a);
      return realSetInterval(...a);
    }) as typeof setInterval;
    try {
      const rg = reguardFetch({ key, fetch: fakeFetch, logger: false, platform: "workers" });
      expect(intervals).toHaveLength(0); // module scope: nothing scheduled
      const held: Array<Promise<unknown>> = [];
      const ctx = {
        waitUntil(this: unknown, p: Promise<unknown>) {
          if (this !== ctx) throw new TypeError("Illegal invocation");
          held.push(p);
        },
      };
      const req = new Request("https://shop.example/api/items", { headers: { cookie: await verdictCookie(key, { claims: [claim("rea")] }) } });
      rg.record(req, Response.json({ ok: true }), ctx);
      for (let i = 0; i < 50 && !held.length; i++) await new Promise((r) => setTimeout(r, 10));
      expect(held.length).toBeGreaterThan(0);
      expect(intervals).toHaveLength(0); // on Workers summaries go out through waitUntil, never a timer
    } finally {
      globalThis.setInterval = realSetInterval;
    }
  });

  it("refuses options the edge can't honour", () => {
    expect(() => reguardFetch({ key, block: { require: ["/api/*"] } as never })).toThrow(expect.objectContaining({ option: "block.require" }));
    expect(() => reguardFetch({ key, forward: false } as never)).toThrow(expect.objectContaining({ code: "removed_option" }));
  });
});

describe("reguard/fastify", () => {
  /** Fastify's plugin surface, enough to drive the plugin with real Node requests. */
  function fakeFastify(trustProxy = false) {
    const hooks: Record<string, Array<(...a: unknown[]) => void>> = {};
    const decorations = new Set<string>();
    const instance = {
      initialConfig: { trustProxy },
      addHook: (name: string, fn: (...a: unknown[]) => void) => void (hooks[name] ??= []).push(fn),
      decorateRequest: (name: string) => void decorations.add(name),
      hasRequestDecorator: (name: string) => decorations.has(name),
    };
    return { instance, hooks, decorations };
  }

  it("decorates the request, answers /_s/* and blocks itself (hijacking the reply), and hands the rest to the route", async () => {
    const f = fakeFastify(true);
    await new Promise<void>((resolve, reject) => (fastifyPlugin as unknown as (i: unknown, o: unknown, d: (e?: Error) => void) => void)(f.instance, { key, block: true, fetch: fakeFetch, logger: false, collect: { requests: false } }, (e) => (e ? reject(e) : resolve())));
    expect([...f.decorations].sort()).toEqual(["reguard", "reguardDecision"]);
    expect((fastifyPlugin as unknown as Record<symbol, unknown>)[Symbol.for("skip-override")]).toBe(true);
    const onRequest = f.hooks.onRequest![0]!;
    let hijacked = 0;
    const server = createServer((raw: IncomingMessage, res: ServerResponse) => {
      const request = { raw, ip: "203.0.113.9" } as { raw: IncomingMessage; ip: string; reguard?: unknown };
      const reply = { raw: res, hijack: () => void hijacked++ };
      onRequest(request, reply, () => {
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ route: true, verdict: request.reguard === null ? null : "set" }));
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    expect(await (await fetch(`${base}/_s/sdk.js`)).text()).toBe("/* sdk */");
    const blocked = await fetch(`${base}/api/items`, { headers: { cookie: await verdictCookie(key, { claims: [claim("rea")] }) } });
    expect(blocked.status).toBe(429);
    expect(hijacked).toBe(2);
    expect(await (await fetch(`${base}/api/items`)).json()).toEqual({ route: true, verdict: null });
    expect(hijacked).toBe(2);
    await new Promise<void>((r) => server.close(() => r()));
    await new Promise<void>((r) => f.hooks.onClose![0]!({}, r));
  });

  it("reports a bad option through Fastify's register callback", async () => {
    const f = fakeFastify();
    const err = await new Promise<Error | undefined>((resolve) => (fastifyPlugin as unknown as (i: unknown, o: unknown, d: (e?: Error) => void) => void)(f.instance, { key, block: { minStage: "alerts" } }, resolve));
    expect(err).toMatchObject({ name: "ReguardConfigError", option: "block.minStage" });
  });
});
