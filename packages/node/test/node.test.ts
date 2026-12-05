import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { signVerdict, type VerdictPayload } from "@re-detect/shared";
import { afterEach, describe, expect, it } from "vitest";
import { createReDetect } from "../src/index.js";

const SITE_KEY = "site-key-for-tests";
const payload = (over: Partial<VerdictPayload> = {}): VerdictPayload => ({
  v: 1,
  sid: "abc123",
  site: "shop",
  outcome: "insufficient_evidence",
  claims: [{ rule: "extraction.claim.session_lifted_plus_enumeration", label: "unauthorized_extraction", stage: "candidate" }],
  exp: Date.now() + 60_000,
  ...over,
});

function fakeFetch() {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  const fn = (async (url: string | URL | Request, init?: RequestInit) => {
    calls.push({ url: String(url), init: init ?? {} });
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json", "x-from": "collector" } });
  }) as typeof fetch;
  return { fn, calls };
}

let server: Server | undefined;
afterEach(() => new Promise<void>((r) => (server ? server.close(() => r()) : r())));

async function listen(handler: (req: IncomingMessage, res: import("node:http").ServerResponse) => void): Promise<string> {
  server = createServer(handler);
  await new Promise<void>((r) => server!.listen(0, "127.0.0.1", r));
  return `http://127.0.0.1:${(server!.address() as AddressInfo).port}`;
}

describe("verdicts", () => {
  const reDetect = createReDetect({ site: "shop", siteKey: SITE_KEY, collector: "https://c.example/_s", collect: { requests: false } });
  afterEach(() => reDetect.close());

  it("verifies the signed cookie and answers flagged() by label and stage", async () => {
    const token = await signVerdict(SITE_KEY, payload());
    const v = await reDetect.readVerdict(`_s=abc123; _sv=${token}`);
    expect(v?.sid).toBe("abc123");
    expect(v?.flagged()).toBe(true);
    expect(v?.flagged({ labels: ["rea"] })).toBe(false);
    expect(v?.flagged({ labels: ["unauthorized_extraction"], minStage: "alert" })).toBe(false);
  });

  it("rejects forged, expired, other-site and other-session tokens", async () => {
    const good = await signVerdict(SITE_KEY, payload());
    expect(await reDetect.readVerdict(`_s=abc123; _sv=${good.slice(0, -2)}xx`)).toBeNull();
    expect(await reDetect.readVerdict(`_s=abc123; _sv=${await signVerdict(SITE_KEY, payload({ exp: Date.now() - 1 }))}`)).toBeNull();
    expect(await reDetect.readVerdict(`_s=abc123; _sv=${await signVerdict(SITE_KEY, payload({ site: "other" }))}`)).toBeNull();
    expect(await reDetect.readVerdict(`_s=zzz999; _sv=${good}`)).toBeNull();
    expect(await reDetect.readVerdict(`_s=abc123; _sv=${await signVerdict("another-key", payload())}`)).toBeNull();
    expect(await reDetect.readVerdict(undefined)).toBeNull();
  });
});

describe("middleware", () => {
  it("puts the verdict on req.reDetect and sends request summaries without raw values", async () => {
    const f = fakeFetch();
    const reDetect = createReDetect({ site: "shop", siteKey: SITE_KEY, collector: "https://c.example/_s", fetch: f.fn, flushIntervalMs: 60_000 });
    const mw = reDetect.middleware();
    let seen: unknown;
    const base = await listen((req, res) => {
      mw(req, res, () => {
        if (req.url?.startsWith("/api/search")) seen = (req as IncomingMessage & { reDetect?: unknown }).reDetect;
        let raw = "";
        req.on("data", (c) => (raw += c));
        req.on("end", () => {
          (req as IncomingMessage & { body?: unknown }).body = raw ? JSON.parse(raw) : undefined; // as a body parser would
          res.setHeader("content-type", "application/json");
          res.end(JSON.stringify({ items: [1, 2, 3] }));
        });
      });
    });
    const token = await signVerdict(SITE_KEY, payload());
    await fetch(`${base}/api/search?q=alice%40example.com&page=2`, {
      method: "POST",
      headers: { cookie: `_s=abc123; _sv=${token}`, "content-type": "application/json", "user-agent": "python-requests/2.32.3" },
      body: JSON.stringify({ password: "hunter2", remember: true }),
    });
    await fetch(`${base}/_s/v1/beacon`, { headers: { cookie: "_s=abc123" } }); // the SDK's own route: never described
    await fetch(`${base}/healthz`, { headers: { cookie: "_s=abc123" } });
    // A browser without a session (first page view, script blocked): nothing worth watching, not sent.
    await fetch(`${base}/api/anonymous`, {
      headers: {
        "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
        "accept-language": "en-US,en;q=0.9",
        "sec-fetch-mode": "cors",
      },
    });
    // A script probing a scanner path without a session: sent, grouped by a keyed hash of the address.
    await fetch(`${base}/.env`);
    expect((seen as { sid?: string })?.sid).toBe("abc123");
    await reDetect.close();
    // The script client's request (a tool carrying a session) goes out at once; the rest at close.
    const batches = f.calls.filter((c) => c.url === "https://c.example/_s/v1/server");
    expect(batches.length).toBeGreaterThanOrEqual(1);
    for (const b of batches) expect(b.init.headers).toMatchObject({ authorization: `Bearer ${SITE_KEY}` });
    const bodies = batches.map((b) => String(b.init.body));
    for (const secret of ["alice", "hunter2"]) for (const body of bodies) expect(body).not.toContain(secret);
    const parsed = bodies.map((b) => JSON.parse(b) as { site: string; events: Array<Record<string, any>> });
    const sent = { site: parsed[0]!.site, events: parsed.flatMap((p) => p.events) };
    expect(sent.site).toBe("shop");
    expect(sent.events.map((e) => e.url)).toEqual(["/api/search?q=&page=", "/healthz", "/.env"]);
    const probe = sent.events[2]!;
    expect(probe.sid).toBeUndefined();
    expect(probe.visitor).toMatch(/^[\w-]{22}$/);
    expect(probe.client.secure).toBe(true); // loopback: browsers would send fetch metadata here
    for (const body of bodies) expect(body).not.toContain("127.0.0.1"); // the address itself never leaves the site
    expect(sent.events[0]!.visitor).toBeUndefined(); // sessions need no visitor key
    const e = sent.events[0]!;
    expect(e.sid).toBe("abc123");
    expect(e.client.ua).toBe("python-requests/2.32.3");
    expect(Object.keys(e.exchange.params).sort()).toEqual(["body.password", "body.remember", "page", "q"]);
    expect(e.exchange.pageValue).toBe(2);
    expect(e.exchange.responseBytes).toBe(JSON.stringify({ items: [1, 2, 3] }).length);
  });

  it("skips ignored paths", async () => {
    const f = fakeFetch();
    const reDetect = createReDetect({ site: "shop", siteKey: SITE_KEY, collector: "https://c.example/_s", fetch: f.fn, ignore: (p) => p === "/healthz" });
    const mw = reDetect.middleware();
    const base = await listen((req, res) => mw(req, res, () => res.end("ok")));
    await fetch(`${base}/healthz`, { headers: { cookie: "_s=abc123" } });
    await reDetect.close();
    expect(f.calls).toHaveLength(0);
  });
});

describe("route", () => {
  it("forwards /_s/* to the collector and relays the answer", async () => {
    const f = fakeFetch();
    const reDetect = createReDetect({ site: "shop", siteKey: SITE_KEY, collector: "https://c.example/_s", fetch: f.fn, collect: { requests: false } });
    const handler = reDetect.route();
    const base = await listen((req, res) => void handler(req, res));
    const res = await fetch(`${base}/_s/v1/init`, { method: "POST", headers: { "content-type": "application/json" }, body: '{"v":1}' });
    expect(res.status).toBe(200);
    expect(res.headers.get("x-from")).toBe("collector");
    expect(f.calls[0]!.url).toBe("https://c.example/_s/v1/init");
    expect(String(Buffer.from(f.calls[0]!.init.body as Uint8Array))).toBe('{"v":1}');
    await reDetect.close();
  });

  it("passes on only Reguard's own cookie, never the visitor's cookies or credentials", async () => {
    const f = fakeFetch();
    const reDetect = createReDetect({ site: "shop", siteKey: SITE_KEY, collector: "https://c.example/_s", fetch: f.fn, collect: { requests: false } });
    const handler = reDetect.route();
    const base = await listen((req, res) => void handler(req, res));
    await fetch(`${base}/_s/sdk.js`, { headers: { cookie: "session=secret; _s=abc123; theme=dark", authorization: "Bearer user-token", "user-agent": "Mozilla/5.0 test" } });
    const sent = new Headers(f.calls[0]!.init.headers);
    expect(sent.get("cookie")).toBe("_s=abc123");
    expect(sent.get("authorization")).toBeNull();
    expect(sent.get("user-agent")).toBe("Mozilla/5.0 test");
    // Signed like reguard()'s: the site, and the visitor's keyed hash in place of any address.
    expect(sent.get("x-reguard-site")).toMatch(/^shop\.[\w-]{16}$/);
    expect(sent.get("x-reguard-visitor")).toMatch(/^[\w-]{22}\.[\w-]{16}$/);
    expect(sent.get("x-forwarded-for")).toBeNull();
    await reDetect.close();
  });
});
