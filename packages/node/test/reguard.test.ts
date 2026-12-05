// reguard(): the one-line middleware (proxy /_s/*, inject the tag, verdicts, blocking, summaries).
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { createHmac } from "node:crypto";
import { gzipSync } from "node:zlib";
import { formatSiteKey, signVerdict, type VerdictPayload } from "@re-detect/shared";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { reguard, type ReguardOptions } from "../src/index.js";
import defaultExport from "../src/index.js";

const SECRET = "test-secret_abc";
const KEY = formatSiteKey("shop", 1, SECRET);
const TAG = '<script async src="/_s/sdk.js" data-site="shop"></script>';
const payload = (over: Partial<VerdictPayload> = {}): VerdictPayload => ({
  v: 1,
  sid: "a".repeat(24),
  site: "shop",
  outcome: "insufficient_evidence",
  claims: [{ rule: "extraction.claim.session_lifted_plus_enumeration", label: "unauthorized_extraction", stage: "candidate" }],
  exp: Date.now() + 60_000,
  ...over,
});
const flaggedCookie = async (over: Partial<VerdictPayload> = {}) => `_s=${"a".repeat(24)}; _sv=${await signVerdict(SECRET, payload(over))}`;

// A stand-in for api.reguard.site that records what reaches it.
interface Seen {
  method: string;
  url: string;
  headers: IncomingMessage["headers"];
  body: string;
}
const seen: Seen[] = [];
/** What the stand-in answers to a batch of summaries (POST /_s/v1/server); unset: 202 and an echo. */
let serverReply: unknown;
/** Status for POST /_s/v1/server when `serverReply` is set (default 200). */
let serverStatus: number | undefined;
let collector: Server;
let collectorUrl = "";
beforeAll(async () => {
  collector = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = Buffer.concat(chunks).toString("utf8");
    seen.push({ method: req.method ?? "", url: req.url ?? "", headers: req.headers, body });
    if (req.url === "/_s/sdk.js") {
      res.setHeader("content-type", "text/javascript; charset=utf-8");
      res.setHeader("cache-control", "public, max-age=300");
      res.write("/* reguard ");
      setTimeout(() => res.end("sdk */"), 5); // arrives in two pieces
      return;
    }
    if (req.url === "/_s/v1/server" && serverReply !== undefined) {
      res.statusCode = serverStatus ?? 200;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(serverReply));
      return;
    }
    res.statusCode = req.url?.startsWith("/_s/v1/init") ? 200 : 202;
    res.setHeader("content-type", "application/json");
    res.setHeader("set-cookie", ["a=1; Path=/", "b=2; Path=/"]);
    res.end(JSON.stringify({ echoed: body.length }));
  });
  await new Promise<void>((r) => collector.listen(0, "127.0.0.1", r));
  collectorUrl = `http://127.0.0.1:${(collector.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((r) => collector.close(() => r())));

let app: Server | undefined;
const opened: Array<{ close(): Promise<void> }> = [];
async function closeApp(): Promise<void> {
  const server = app;
  app = undefined;
  if (!server) return;
  server.closeAllConnections();
  await new Promise<void>((r) => server.close(() => r()));
}
afterEach(async () => {
  // Close first: closing flushes queued summaries, which must not land in the next test's `seen`.
  await Promise.all(opened.splice(0).map((m) => m.close()));
  await closeApp();
  seen.length = 0;
  serverReply = undefined;
  serverStatus = undefined;
});

type Handler = (req: IncomingMessage & { reguard?: unknown; reDetect?: unknown; body?: unknown }, res: ServerResponse) => void;
/** An Express-like server: reguard() first, then the app's handler (optionally a body parser before it). */
async function serve(handler: Handler, options: ReguardOptions = {}, before?: (req: IncomingMessage & { body?: unknown }) => Promise<void>): Promise<string> {
  const mw = reguard({ key: KEY, collector: collectorUrl, ...options });
  opened.push(mw);
  app = createServer(async (req, res) => {
    if (before) await before(req);
    mw(req, res, () => handler(req, res));
  });
  await new Promise<void>((r) => app!.listen(0, "127.0.0.1", r));
  return `http://127.0.0.1:${(app!.address() as AddressInfo).port}`;
}
const html = (body = "<!doctype html><html><head><title>Shop</title></head><body>Hello</body></html>"): Handler => (_req, res) => {
  res.setHeader("content-type", "text/html; charset=utf-8");
  res.setHeader("content-length", Buffer.byteLength(body));
  res.end(body);
};

describe("exports", () => {
  it("is the default export and a named export", () => {
    expect(defaultExport).toBe(reguard);
    expect(reguard({ key: KEY, collect: { requests: false } }).site).toBe("shop");
  });
});

describe("serving /_s/*", () => {
  it("streams the script from Reguard", async () => {
    const base = await serve(() => {
      throw new Error("the app never sees /_s/*");
    });
    const res = await fetch(`${base}/_s/sdk.js`);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/javascript");
    expect(res.headers.get("cache-control")).toBe("public, max-age=300");
    expect(await res.text()).toBe("/* reguard sdk */");
    expect(seen[0]).toMatchObject({ method: "GET", url: "/_s/sdk.js" });
  });

  it("passes POST bodies through, with the visitor's keyed hash (never the address) and only Reguard's own cookie", async () => {
    const base = await serve(() => {});
    const body = JSON.stringify({ v: 1, site: "shop", path: "/", deviceId: "d", pad: "x".repeat(70_000) });
    const res = await fetch(`${base}/_s/v1/init?x=1`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        cookie: `app_session=SECRET; _s=${"b".repeat(24)}; theme=dark`,
        authorization: "Bearer app-token",
        "x-forwarded-for": "203.0.113.9",
        "x-real-ip": "203.0.113.9",
        "cf-connecting-ip": "203.0.113.9",
        forwarded: "for=203.0.113.9",
        referer: "http://shop.example/orders/12345?token=abc",
        // A visitor can send any header: never one of Reguard's own.
        "x-reguard-visitor": "spoofed.AAAAAAAAAAAAAAAA",
        "x-reguard-site": "other.AAAAAAAAAAAAAAAA",
      },
      body,
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ echoed: body.length });
    expect(res.headers.getSetCookie()).toEqual(["a=1; Path=/", "b=2; Path=/"]);
    const got = seen.find((s) => s.url === "/_s/v1/init?x=1")!;
    expect(got.method).toBe("POST");
    expect(got.body).toBe(body);
    expect(got.headers["content-type"]).toBe("application/json");
    expect(got.headers.cookie).toBe(`_s=${"b".repeat(24)}`);
    expect(got.headers.authorization).toBeUndefined();
    // The address leaves only as a keyed hash, signed with the site's key; no header that carries it is passed on.
    const { createHmac } = await import("node:crypto");
    const mac = (s: string) => createHmac("sha256", SECRET).update(s).digest("base64url").slice(0, 16);
    const hash = createHmac("sha256", SECRET).update("visitor:203.0.113.9").digest("base64url").slice(0, 22);
    expect(got.headers["x-reguard-visitor"]).toBe(`${hash}.${mac(`visitor-header:${hash}`)}`);
    for (const h of ["x-forwarded-for", "x-real-ip", "cf-connecting-ip", "forwarded"]) expect(got.headers[h]).toBeUndefined();
    expect(JSON.stringify(got.headers)).not.toContain("203.0.113.9");
    // The page's address never leaves: the Referer is cut to its origin.
    expect(got.headers.referer).toBe("http://shop.example/");
    // The site, signed with the site's key (lets Reguard attribute hits on its decoys); never the key itself.
    expect(got.headers["x-reguard-site"]).toBe(`shop.${mac("prefix:shop")}`);
    expect(JSON.stringify(got.headers)).not.toContain(SECRET);
  });

  it("still sends the body when a body parser already read it", async () => {
    const parse = async (req: IncomingMessage & { body?: unknown }) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      req.body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    };
    const base = await serve(() => {}, {}, parse);
    await fetch(`${base}/_s/v1/beacon`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ sid: "x", seq: 3 }) });
    expect(JSON.parse(seen.find((s) => s.url === "/_s/v1/beacon")!.body)).toEqual({ sid: "x", seq: 3 });
  });

  it("answers 502 when Reguard can't be reached, without touching the app", async () => {
    const mw = reguard({ key: KEY, collector: "http://127.0.0.1:9", collect: { requests: false } });
    opened.push(mw);
    app = createServer((req, res) => mw(req, res, () => res.end("app")));
    await new Promise<void>((r) => app!.listen(0, "127.0.0.1", r));
    const res = await fetch(`http://127.0.0.1:${(app!.address() as AddressInfo).port}/_s/sdk.js`);
    expect(res.status).toBe(502);
  });
});

describe("adding the script tag", () => {
  it("adds it right after <head>, once, with a correct length", async () => {
    const base = await serve(html());
    const text = await (await fetch(base)).text();
    expect(text).toBe(`<!doctype html><html><head>${TAG}<title>Shop</title></head><body>Hello</body></html>`);
  });

  it("never mistakes </header> for </head>", async () => {
    const noHead = "<html><body><header>h</header><main>m</main></body></html>";
    let base = await serve(html(noHead));
    expect(await (await fetch(base)).text()).toBe(noHead);
    await closeApp();
    base = await serve(html("<html><title>t</title></head ><body><header>h</header></body></html>"));
    expect(await (await fetch(base)).text()).toBe(`<html><title>t</title>${TAG}</head ><body><header>h</header></body></html>`);
  });

  it("works when the page streams in pieces, split anywhere, and keeps non-UTF-8 bytes intact", async () => {
    const base = await serve((_req, res) => {
      res.writeHead(200, { "Content-Type": "text/html; charset=iso-8859-1" });
      res.write("<!doctype html><html><he");
      res.write(Buffer.from([0x61, 0x64, 0x20, 0x6c, 0x61, 0x6e, 0x67, 0x3d, 0x22, 0x66, 0x72, 0x22, 0x3e])); // ad lang="fr">
      res.write(Buffer.from([0x3c, 0x74, 0x69, 0x74, 0x6c, 0x65, 0x3e, 0x43, 0x61, 0x66, 0xe9])); // <title>Café (latin-1)
      setTimeout(() => res.end("</title></head><body>ok</body></html>"), 5);
    });
    const bytes = Buffer.from(await (await fetch(base)).arrayBuffer());
    const expected = Buffer.concat([
      Buffer.from(`<!doctype html><html><head lang="fr">${TAG}<title>Caf`),
      Buffer.from([0xe9]),
      Buffer.from("</title></head><body>ok</body></html>"),
    ]);
    expect(bytes.equals(expected)).toBe(true);
  });

  it("leaves pages that already load the script, non-HTML and compressed responses untouched", async () => {
    const present = `<!doctype html><html><head><script async src="https://api.reguard.site/_s/sdk.js" data-site="shop"></script></head><body></body></html>`;
    let base = await serve(html(present));
    expect(await (await fetch(base)).text()).toBe(present);
    await closeApp();

    const json = JSON.stringify({ head: "<head>" });
    base = await serve((_req, res) => {
      res.setHeader("content-type", "application/json");
      res.end(json);
    });
    expect(await (await fetch(base)).text()).toBe(json);
    await closeApp();

    const page = "<!doctype html><html><head><title>z</title></head><body></body></html>";
    const gz = gzipSync(page);
    base = await serve((_req, res) => {
      res.setHeader("content-type", "text/html");
      res.setHeader("content-encoding", "gzip");
      res.setHeader("content-length", gz.length);
      res.end(gz);
    });
    expect(await (await fetch(base)).text()).toBe(page); // fetch decompresses: unchanged underneath
  });

  it("can be turned off", async () => {
    const base = await serve(html(), { inject: false });
    expect(await (await fetch(base)).text()).not.toContain("/_s/sdk.js");
  });
});

describe("verdicts", () => {
  it("puts the verified verdict on req.reguard (and req.reDetect), null when absent or forged", async () => {
    const got: unknown[] = [];
    const base = await serve((req, res) => {
      got.push(req.reguard, req.reDetect);
      res.end();
    });
    await fetch(base, { headers: { cookie: await flaggedCookie() } });
    const v = got[0] as { sid: string; flagged(o?: { labels?: string[] }): boolean };
    expect(v.sid).toBe("a".repeat(24));
    expect(v.flagged()).toBe(true);
    expect(v.flagged({ labels: ["rea"] })).toBe(false);
    expect(got[1]).toBe(got[0]);
    got.length = 0;
    await fetch(base, { headers: { cookie: `_s=${"a".repeat(24)}; _sv=v1.forged.sig` } });
    await fetch(base);
    expect(got).toEqual([null, null, null, null]);
  });
});

describe("blocking", () => {
  const app404: Handler = (_req, res) => {
    res.setHeader("content-type", "text/html");
    res.end("<html><head></head><body>the real page</body></html>");
  };

  it("answers flagged visitors with 429: JSON for API calls, a short page for documents", async () => {
    const base = await serve(app404, { block: true });
    const cookie = await flaggedCookie();
    const api = await fetch(`${base}/api/answers`, { headers: { cookie, accept: "application/json" } });
    expect(api.status).toBe(429);
    expect(api.headers.get("retry-after")).toBe("120");
    expect((await api.json()) as { error: string }).toHaveProperty("error");
    const doc = await fetch(base, { headers: { cookie, accept: "text/html,application/xhtml+xml", "sec-fetch-dest": "document" } });
    expect(doc.status).toBe(429);
    expect(doc.headers.get("content-type")).toContain("text/html");
    const text = await doc.text();
    expect(text).toContain("Please slow down");
    expect(text).not.toContain("the real page");
    expect(text).not.toContain("/_s/sdk.js"); // the block page doesn't restart the script
    // Visitors without a flagged verdict get the real page.
    expect((await fetch(base)).status).toBe(200);
  });

  it("never blocks /_s/*, and honours labels and status", async () => {
    const cookie = await flaggedCookie();
    let base = await serve(app404, { block: true });
    expect((await fetch(`${base}/_s/sdk.js`, { headers: { cookie } })).status).toBe(200);
    await closeApp();
    base = await serve(app404, { block: { labels: ["rea"] } });
    expect((await fetch(base, { headers: { cookie } })).status).toBe(200); // the claim is extraction, not REA
    await closeApp();
    base = await serve(app404, { block: { labels: ["unauthorized_extraction"], status: 403 } });
    expect((await fetch(base, { headers: { cookie } })).status).toBe(403);
  });
});

describe("blocking without the browser", () => {
  const app: Handler = (req, res) => {
    if (req.url?.startsWith("/api/")) {
      res.setHeader("content-type", "application/json");
      res.end('{"ok":true}');
      return;
    }
    res.setHeader("content-type", "text/html");
    res.end("<html><head></head><body>page</body></html>");
  };
  const claim = { rule: "exploration.claim.crawler_plus_enumeration", label: "automated_exploration", stage: "candidate" };
  const until = async (ok: () => Promise<boolean>) => {
    for (let i = 0; i < 40 && !(await ok()); i++) await new Promise((r) => setTimeout(r, 25));
  };

  it("blocks the sessions and visitors the collector flags in its reply, with no verdict cookie at all", async () => {
    const sid = "b".repeat(24);
    const visitor = createHmac("sha256", SECRET).update("visitor:203.0.113.50").digest("base64url").slice(0, 22);
    const from = { "x-forwarded-for": "203.0.113.50" };
    serverReply = { applied: 1, flagged: { sessions: [{ sid, claims: [claim] }], visitors: [{ visitor, claims: [claim] }] } };
    const base = await serve(app, { block: true, flushIntervalMs: 20 });
    expect((await fetch(`${base}/api/items`, { headers: { ...from, cookie: `_s=${sid}` } })).status).toBe(200); // reported, not yet flagged
    await until(async () => seen.some((x) => x.url === "/_s/v1/server"));
    await new Promise((r) => setTimeout(r, 50));
    expect((await fetch(`${base}/api/items`, { headers: { ...from, cookie: `_s=${sid}` } })).status).toBe(429);
    expect((await fetch(`${base}/api/items`, { headers: from })).status).toBe(429); // the same visitor without any cookie
    expect((await fetch(`${base}/api/items`)).status).toBe(200); // your own server (loopback) is never flagged by address
    expect((await fetch(`${base}/_s/sdk.js`)).status).toBe(200); // never /_s/*
    // Someone else behind the same address, with a live clean session of their own: not blocked.
    const neighbour = `_s=${"c".repeat(24)}; _sv=${await signVerdict(SECRET, payload({ sid: "c".repeat(24), claims: [], exp: Date.now() + 10 * 60_000 }))}`;
    expect((await fetch(`${base}/api/items`, { headers: { ...from, cookie: neighbour } })).status).toBe(200);
    await closeApp();
    const narrow = await serve(app, { block: { labels: ["rea"] }, flushIntervalMs: 20 });
    expect((await fetch(`${narrow}/api/items`, { headers: { cookie: `_s=${sid}` } })).status).toBe(200);
  });

  it("require: those routes need a fresh verdict; each tagged page opens a short grace for its first calls", async () => {
    const base = await serve(app, { block: { require: ["/api/*"], requireGraceRequests: 2, requireRefreshRequests: 5 } });
    expect((await fetch(`${base}/api/items`)).status).toBe(429); // never ran the page
    expect((await fetch(base, { headers: { accept: "text/html" } })).status).toBe(200);
    expect((await fetch(`${base}/api/items`)).status).toBe(200);
    expect((await fetch(`${base}/api/items`)).status).toBe(200);
    expect((await fetch(`${base}/api/items`)).status).toBe(429); // grace spent
    const fresh = `_s=${"a".repeat(24)}; _sv=${await signVerdict(SECRET, payload({ claims: [], exp: Date.now() + 10 * 60_000 }))}`;
    expect((await fetch(`${base}/api/items`, { headers: { cookie: fresh } })).status).toBe(200);
    const stale = `_s=${"a".repeat(24)}; _sv=${await signVerdict(SECRET, payload({ claims: [], exp: Date.now() + 10 * 60_000 - 61_000 }))}`;
    // An aged verdict gets a short refresh grace once (an open page back from idle), then ages out.
    for (let i = 0; i < 5; i++) expect((await fetch(`${base}/api/items`, { headers: { cookie: stale } })).status).toBe(200);
    expect((await fetch(`${base}/api/items`, { headers: { cookie: stale } })).status).toBe(429); // a lifted verdict ages out
    expect((await fetch(`${base}/other`)).status).toBe(200); // other routes are unaffected
  });

  it("require: only pages actually served open a grace; a redirect counts as nothing", async () => {
    const redirecting: Handler = (req, res) => {
      if (req.url === "/go") {
        res.statusCode = 302;
        res.setHeader("location", "/");
        res.setHeader("content-type", "text/html");
        res.end("<p>Found. Redirecting to /</p>");
        return;
      }
      if (req.url?.startsWith("/api/")) {
        res.setHeader("content-type", "application/json");
        res.end('{"ok":true}');
        return;
      }
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" }); // headers only via writeHead
      res.end("<html><head></head><body>page</body></html>");
    };
    const base = await serve(redirecting, { block: { require: ["/api/*"], requireGracePages: 1 } });
    const nav = { accept: "text/html", "sec-fetch-dest": "document" };
    expect((await fetch(`${base}/go`, { headers: nav, redirect: "manual" })).status).toBe(302);
    expect((await fetch(`${base}/api/items`)).status).toBe(429); // the redirect opened no grace
    expect((await fetch(base, { headers: nav })).status).toBe(200); // the page it led to: page 1 of 1
    expect((await fetch(`${base}/api/items`)).status).toBe(200); // its grace
  });

  it("require: a visitor whose script never reports stops earning grace after a few pages; a live script resets it", async () => {
    const base = await serve(app, { block: { require: ["/api/*"], requireGracePages: 2 } });
    const page = () => fetch(base, { headers: { accept: "text/html" } });
    const api = (cookie?: string) => fetch(`${base}/api/items`, { headers: cookie ? { cookie } : {} });
    for (let i = 0; i < 2; i++) {
      expect((await page()).status).toBe(200);
      expect((await api()).status).toBe(200); // pages 1 and 2: grace
    }
    expect((await page()).status).toBe(200); // the page itself still loads
    expect((await api()).status).toBe(429); // page 3 without a report: no grace
    const fresh = `_s=${"a".repeat(24)}; _sv=${await signVerdict(SECRET, payload({ claims: [], exp: Date.now() + 10 * 60_000 }))}`;
    expect((await api(fresh)).status).toBe(200); // the script reported: reset
    expect((await page()).status).toBe(200);
    expect((await api()).status).toBe(200); // grace again
  });
});

describe("request summaries", () => {
  it("sends hashes and shapes to Reguard with the site key, never values", async () => {
    const mw = reguard({ key: KEY, collector: collectorUrl, flushIntervalMs: 60_000 });
    opened.push(mw);
    app = createServer((req, res) =>
      mw(req, res, () => {
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ answer: 42 }));
      }),
    );
    await new Promise<void>((r) => app!.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(app!.address() as AddressInfo).port}`;
    await fetch(`${base}/api/answers?email=someone%40example.com&page=2`, { headers: { cookie: `_s=${"a".repeat(24)}` } });
    await new Promise((r) => setTimeout(r, 20)); // the summary is queued on "finish"
    await mw.flush();
    const batch = seen.find((s) => s.url === "/_s/v1/server")!;
    expect(batch.headers.authorization).toBe(`Bearer ${KEY}`);
    expect(batch.body).not.toContain("someone");
    const { site, events } = JSON.parse(batch.body) as { site: string; events: Array<{ url: string; sid: string }> };
    expect(site).toBe("shop");
    expect(events[0]).toMatchObject({ sid: "a".repeat(24) });
    expect(events[0]!.url).not.toContain("example.com");
  });
});

describe("collect: what Reguard receives", () => {
  type Event = { sid?: string; visitor?: string; url: string; item?: string; traits?: Record<string, unknown>; exchange?: { endpoint: string; item?: string } };
  type Batch = { site: string; collect: Record<string, unknown>; events: Event[] };
  /** A JSON API plus pages, behind reguard() with these options; returns a fetcher and a summary reader. */
  async function site(collect: ReguardOptions["collect"], extra: ReguardOptions = {}) {
    const mw = reguard({ key: KEY, collector: collectorUrl, flushIntervalMs: 60_000, collect, ...extra });
    opened.push(mw);
    app = createServer((req, res) =>
      mw(req, res, () => {
        const path = (req.url ?? "/").split("?")[0]!;
        if (path.startsWith("/api/")) {
          res.setHeader("content-type", "application/json");
          return res.end(JSON.stringify([{ id: 1 }, { id: 2 }]));
        }
        if (path === "/.env" || path === "/robots.txt" || path.startsWith("/missing")) res.statusCode = 404;
        res.setHeader("content-type", "text/html; charset=utf-8");
        res.end("<!doctype html><html><head><title>Shop</title></head><body>page</body></html>");
      }),
    );
    await new Promise<void>((r) => app!.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(app!.address() as AddressInfo).port}`;
    const summaries = async (): Promise<Batch[]> => {
      await new Promise((r) => setTimeout(r, 20)); // summaries are queued on "finish"
      await mw.flush();
      // A tool's request goes out at once, so events can span batches: read them as one.
      const batches = seen.filter((s) => s.url === "/_s/v1/server").map((s) => JSON.parse(s.body) as Batch);
      return batches.length ? [{ ...batches[0]!, events: batches.flatMap((b) => b.events) }] : [];
    };
    return { base, summaries };
  }
  const SESSION = { cookie: `_s=${"a".repeat(24)}` };
  const TOOL = { "user-agent": "python-requests/2.32.3" }; // cookieless and watchworthy: summarized with a visitor hash

  it("defaults: masked addresses with a keyed hash, the visitor's keyed hash, an unchanged tag", async () => {
    const { base, summaries } = await site(undefined);
    expect(await (await fetch(`${base}/orders/12345`)).text()).toContain(TAG);
    await fetch(`${base}/api/orders/12345?email=a%40b.c`, { headers: SESSION });
    await fetch(`${base}/missing/thing`, { headers: TOOL });
    const [batch] = await summaries();
    expect(batch!.collect).toEqual({ pages: "masked", addresses: "hashed", behavior: true });
    const api = batch!.events.find((e) => e.sid)!;
    expect(api.url).toBe("/api/orders/:n?email=");
    expect(api.item).toMatch(/^[\w-]{16}$/);
    expect(api.traits).toBeUndefined();
    expect(api.exchange!.endpoint).toBe("/api/orders/:n");
    expect(batch!.events.find((e) => !e.sid)!.visitor).toMatch(/^[\w-]{22}$/);
  });

  it('pages "hashed": no addresses, only keyed hashes and the kind of request (well-known names kept)', async () => {
    const { base, summaries } = await site({ pages: "hashed" });
    expect(await (await fetch(`${base}/orders/12345`)).text()).toContain(' data-pages="hashed"');
    await fetch(`${base}/api/orders/12345?email=a%40b.c`, { headers: SESSION });
    await fetch(`${base}/.env`, { headers: TOOL });
    await fetch(`${base}/robots.txt`, { headers: TOOL });
    const [batch] = await summaries();
    expect(JSON.stringify(batch)).not.toMatch(/orders|12345|email=/);
    const api = batch!.events.find((e) => e.sid && e.traits?.kind === "api")!;
    expect(api.url).toBe("");
    expect(api.item).toMatch(/^[\w-]{16}$/);
    expect(api.exchange!.endpoint).toMatch(/^~[\w-]{16}$/);
    expect(api.exchange!.item).toMatch(/^[\w-]{16}$/);
    expect(batch!.events.find((e) => e.traits?.family)!.traits).toEqual({ kind: "static", family: ".env" }); // the collector counts /.env as a file too
    expect(batch!.events.find((e) => e.traits?.discovery)!.traits).toEqual({ kind: "static", discovery: "/robots.txt" });
  });

  it('pages "off": no addresses and no hashes of them, only the kind of request', async () => {
    const { base, summaries } = await site({ pages: "off" });
    await fetch(`${base}/api/orders/12345`, { headers: SESSION });
    await fetch(`${base}/orders/777`, { headers: SESSION });
    const [batch] = await summaries();
    expect(batch!.collect.pages).toBe("off");
    for (const e of batch!.events) {
      expect(e.url).toBe("");
      expect(e.item).toBeUndefined();
      expect(e.traits).toBeDefined();
    }
    const api = batch!.events.find((e) => e.traits?.kind === "api")!;
    expect(api.exchange!.endpoint).toBe("");
    expect(api.exchange!.item).toBeUndefined();
    expect(batch!.events.find((e) => e.traits?.kind === "document")).toBeDefined();
  });

  it('addresses "off": nothing about the address in summaries, and only a signed "-" when serving /_s/*', async () => {
    const { base, summaries } = await site({ addresses: "off" });
    expect(await (await fetch(base)).text()).toContain(' data-addresses="off"');
    await fetch(`${base}/api/orders`, { headers: { ...SESSION, "x-forwarded-for": "203.0.113.9" } });
    // Cookieless requests could only be grouped by address: not sent at all.
    await fetch(`${base}/missing/thing`, { headers: { ...TOOL, "x-forwarded-for": "203.0.113.9" } });
    await fetch(`${base}/_s/v1/init`, { method: "POST", headers: { "content-type": "application/json", "x-forwarded-for": "203.0.113.9" }, body: "{}" });
    const [batch] = await summaries();
    expect(batch!.collect.addresses).toBe("off");
    expect(batch!.events.map((e) => e.sid)).toEqual(["a".repeat(24)]);
    for (const e of batch!.events) expect(e.visitor).toBeUndefined();
    expect(JSON.stringify(batch)).not.toContain("203.0.113.9");
    const init = seen.find((s) => s.url === "/_s/v1/init")!;
    const { createHmac } = await import("node:crypto");
    expect(init.headers["x-reguard-visitor"]).toBe(`-.${createHmac("sha256", SECRET).update("visitor-header:-").digest("base64url").slice(0, 16)}`);
    expect(JSON.stringify(init.headers)).not.toContain("203.0.113.9");
  });

  it("behavior: false and requests: false", async () => {
    const { base, summaries } = await site({ behavior: false, requests: false });
    expect(await (await fetch(base)).text()).toContain(' data-behavior="off"');
    await fetch(`${base}/api/x`, { headers: SESSION });
    expect(await summaries()).toEqual([]);
  });

  it("skip: no tag and no summaries on those pages; blocking still reads the verdict there", async () => {
    const { base, summaries } = await site({ skip: ["/account/*", "/billing"] }, { block: true });
    const page = await (await fetch(`${base}/shop`)).text();
    expect(page).toContain('data-skip="/account/*,/billing"');
    for (const p of ["/account", "/account/settings", "/billing"]) {
      const text = await (await fetch(`${base}${p}`, { headers: SESSION })).text();
      expect(text).not.toContain("/_s/sdk.js");
    }
    expect(await (await fetch(`${base}/billing/history`)).text()).toContain("/_s/sdk.js"); // "/billing" is exact
    const cookie = await flaggedCookie();
    expect((await fetch(`${base}/account/settings`, { headers: { cookie } })).status).toBe(429);
    const events = (await summaries()).flatMap((b) => b.events);
    expect(events.map((e) => e.url).sort()).toEqual(["/billing/history", "/shop"]);
  });

  it("refuses a value it can't use at startup, naming the option (no silent fallback)", () => {
    expect(() => reguard({ key: KEY, collect: { addresses: "never" as never } })).toThrow(/collect\.addresses must be one of "hashed", "off"/);
    expect(() => reguard({ key: KEY, collect: { behavior: "sometimes" as never } })).toThrow(expect.objectContaining({ name: "ReguardConfigError", option: "collect.behavior", code: "invalid_type" }));
    expect(() => reguard({ collect: { pages: "hash" as never } })).toThrow(/collect\.pages/); // even without a key
  });
});

describe("without a key", () => {
  it("passes everything through and warns once", async () => {
    const saved = process.env.REGUARD_KEY;
    delete process.env.REGUARD_KEY;
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const a = reguard();
      const b = reguard();
      expect(a.site).toBeUndefined();
      expect(warn.mock.calls.length).toBeLessThanOrEqual(1);
      app = createServer((req, res) => a(req, res, () => b(req, res, () => res.end(`app ${req.url}`))));
      await new Promise<void>((r) => app!.listen(0, "127.0.0.1", r));
      const base = `http://127.0.0.1:${(app!.address() as AddressInfo).port}`;
      expect(await (await fetch(`${base}/_s/sdk.js`)).text()).toBe("app /_s/sdk.js");
      await a.close();
    } finally {
      warn.mockRestore();
      if (saved !== undefined) process.env.REGUARD_KEY = saved;
    }
  });

  it("reads REGUARD_KEY from the environment", () => {
    const saved = process.env.REGUARD_KEY;
    process.env.REGUARD_KEY = KEY;
    try {
      const mw = reguard({ collect: { requests: false } });
      opened.push(mw);
      expect(mw.site).toBe("shop");
    } finally {
      if (saved === undefined) delete process.env.REGUARD_KEY;
      else process.env.REGUARD_KEY = saved;
    }
  });
});

describe("pace: faster than a person", () => {
  const app: Handler = (req, res) => {
    if (req.url?.startsWith("/missing")) {
      res.statusCode = 404;
      res.end("not found");
      return;
    }
    if (req.url?.startsWith("/api/")) {
      res.setHeader("content-type", "application/json");
      res.end('{"ok":true}');
      return;
    }
    if (req.url?.startsWith("/static/")) {
      res.setHeader("content-type", "text/javascript");
      res.setHeader("SourceMap", "/static/app.js.map");
      res.writeHead(200, { "X-SourceMap": "/static/app.js.map" });
      res.end("void 0;\n//# sourceMappingURL=app.js.map");
      return;
    }
    res.setHeader("content-type", "text/html");
    res.end("<html><head></head><body>page</body></html>");
  };
  const tool = { "x-forwarded-for": "198.51.100.77" };
  // A person's browser: its user agent, Accept-Language and fetch metadata (one added header isn't enough).
  const browser = { ...tool, "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36", "accept-language": "en-US,en;q=0.9", "sec-fetch-dest": "document", "sec-fetch-mode": "navigate", accept: "text/html" };
  const until = async (ok: () => boolean) => {
    for (let i = 0; i < 40 && !ok(); i++) await new Promise((r) => setTimeout(r, 25));
  };

  it("pages: a client that doesn't present as a browser gets a burst, then 429; browsers and search crawlers never do", async () => {
    const base = await serve(app, { block: { pace: { documents: { burst: 3, perSecond: 0.001 } } }, flushIntervalMs: 60_000 });
    const statuses: number[] = [];
    for (let i = 0; i < 5; i++) statuses.push((await fetch(`${base}/docs/page-${i}`, { headers: tool })).status);
    expect(statuses).toEqual([200, 200, 200, 429, 429]);
    const paced = await fetch(`${base}/docs/page-9`, { headers: tool });
    expect(paced.headers.get("retry-after")).toBe("2");
    expect(await paced.json()).toMatchObject({ error: expect.stringContaining("Slow down"), code: "reguard.pace" });
    // JSON and server-side calls aren't pages: an API at a page-like path never uses up the burst.
    for (let i = 0; i < 6; i++) expect((await fetch(`${base}/api/v-${i}`, { headers: { "x-forwarded-for": "198.51.100.78" } })).status).toBe(200);
    // Your own servers (no public address) are never paced.
    for (let i = 0; i < 6; i++) expect((await fetch(`${base}/docs/ssr-${i}`)).status).toBe(200);
    // The same address in a browser (an office or carrier address shared with the tool): never paced.
    for (let i = 0; i < 6; i++) expect((await fetch(`${base}/docs/b-${i}`, { headers: browser })).status).toBe(200);
    for (let i = 0; i < 6; i++) expect((await fetch(`${base}/docs/g-${i}`, { headers: { ...tool, "user-agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" } })).status).toBe(200);
    // Reguard hears about it at once, without waiting for the (here: one-minute) flush tick.
    await until(() => seen.some((x) => x.url === "/_s/v1/server" && x.body.includes('"pace":"document"')));
    const batch = seen.find((x) => x.url === "/_s/v1/server" && x.body.includes('"pace":"document"'));
    expect(batch).toBeDefined();
    expect(JSON.parse(batch!.body).events.find((e: { pace?: string }) => e.pace)).toMatchObject({ pace: "document", status: 429, visitor: expect.any(String) });
  });

  it("not-found answers: a client probing paths cools down; a browser's missing page doesn't count", async () => {
    const base = await serve(app, { block: { pace: { notFound: { burst: 2, perSecond: 0.001 } } } });
    for (let i = 0; i < 4; i++) expect((await fetch(`${base}/missing/b-${i}`, { headers: browser })).status).toBe(404);
    expect((await fetch(`${base}/docs/ok`, { headers: browser })).status).toBe(200);
    expect((await fetch(`${base}/missing/a`, { headers: tool })).status).toBe(404);
    expect((await fetch(`${base}/missing/b`, { headers: tool })).status).toBe(404);
    expect((await fetch(`${base}/missing/c`, { headers: tool })).status).toBe(404); // the third miss runs the bucket out
    await new Promise((r) => setTimeout(r, 20));
    expect((await fetch(`${base}/docs/ok`, { headers: tool })).status).toBe(429); // cooling down, whatever it asks for
    expect((await fetch(`${base}/docs/ok`, { headers: browser })).status).toBe(200); // a browser at the same address isn't
  });

  it("API calls on require routes: per page session, with a live verdict too", async () => {
    const base = await serve(app, { block: { require: ["/api/*"], pace: { api: { burst: 3, perSecond: 0.001 } } } });
    const fresh = `_s=${"a".repeat(24)}; _sv=${await signVerdict(SECRET, payload({ claims: [], exp: Date.now() + 10 * 60_000 }))}`;
    const statuses: number[] = [];
    for (let i = 0; i < 5; i++) statuses.push((await fetch(`${base}/api/items/${i}`, { headers: { ...tool, cookie: fresh, "sec-fetch-dest": "empty" } })).status);
    expect(statuses).toEqual([200, 200, 200, 429, 429]);
    const other = `_s=${"d".repeat(24)}; _sv=${await signVerdict(SECRET, payload({ sid: "d".repeat(24), claims: [], exp: Date.now() + 10 * 60_000 }))}`;
    expect((await fetch(`${base}/api/items/1`, { headers: { ...tool, cookie: other, "sec-fetch-dest": "empty" } })).status).toBe(200); // another page has its own
    expect((await fetch(`${base}/docs/x`, { headers: browser })).status).toBe(200); // pages aren't API calls
  });

  it("off with pace: false; the default is generous enough for an SPA's burst on load", async () => {
    const off = await serve(app, { block: { pace: false } });
    for (let i = 0; i < 40; i++) expect((await fetch(`${off}/docs/p-${i}`, { headers: tool })).status).toBe(200);
    await closeApp();
    const base = await serve(app, { block: { require: ["/api/*"] } });
    const fresh = `_s=${"a".repeat(24)}; _sv=${await signVerdict(SECRET, payload({ claims: [], exp: Date.now() + 10 * 60_000 }))}`;
    const burst = await Promise.all(Array.from({ length: 30 }, (_, i) => fetch(`${base}/api/w/${i}`, { headers: { cookie: fresh, "sec-fetch-dest": "empty" } })));
    expect(burst.every((r) => r.status === 200)).toBe(true);
  });
});

describe("source maps", () => {
  const app: Handler = (req, res) => {
    if (req.url?.endsWith(".map")) {
      res.setHeader("content-type", "application/json");
      res.end('{"version":3,"sourcesContent":["secret"]}');
      return;
    }
    res.setHeader("content-type", "text/javascript");
    res.setHeader("SourceMap", "/static/app.js.map");
    res.writeHead(200, { "X-SourceMap": "/static/app.js.map" });
    res.end("void 0;");
  };

  it("with block, maps answer 404 and SourceMap headers are dropped; the request is still reported", async () => {
    const base = await serve(app, { block: true, flushIntervalMs: 20 });
    const map = await fetch(`${base}/static/app.js.map`);
    expect(map.status).toBe(404);
    expect(await map.text()).toBe("");
    const js = await fetch(`${base}/static/app.js`);
    expect(js.status).toBe(200);
    expect(js.headers.get("sourcemap")).toBeNull();
    expect(js.headers.get("x-sourcemap")).toBeNull();
    for (let i = 0; i < 40 && !seen.some((x) => x.url === "/_s/v1/server"); i++) await new Promise((r) => setTimeout(r, 25));
    expect(seen.find((x) => x.url === "/_s/v1/server")?.body).toContain('"status":404');
  });

  it("served as usual without block, or with sourceMaps: \"allow\"", async () => {
    const base = await serve(app);
    expect((await fetch(`${base}/static/app.js.map`)).status).toBe(200);
    expect((await fetch(`${base}/static/app.js`)).headers.get("sourcemap")).toBe("/static/app.js.map");
    await closeApp();
    const allowed = await serve(app, { block: true, sourceMaps: "allow" });
    expect((await fetch(`${allowed}/static/app.js.map`)).status).toBe(200);
  });
});

describe("quiet SDK support", () => {
  it("with require, the tag asks the page to keep its verdict fresh (half the allowed age)", async () => {
    const base = await serve(html(), { block: { require: ["/api/*"] } });
    expect(await (await fetch(base, { headers: { accept: "text/html" } })).text()).toContain('data-site="shop" data-fresh="30"');
    await closeApp();
    const plain = await serve(html(), { block: true });
    expect(await (await fetch(plain, { headers: { accept: "text/html" } })).text()).toContain(TAG);
  });

  it("backs off when the collector refuses summaries over the monthly limit", async () => {
    serverReply = { error: "monthly usage limit reached" };
    serverStatus = 429;
    const errors: unknown[] = [];
    const base = await serve(html(), { flushIntervalMs: 20, onError: (e) => errors.push(e) });
    const mw = opened[opened.length - 1] as unknown as { flush(): Promise<void> };
    await fetch(`${base}/docs/a`, { headers: { cookie: `_s=${"a".repeat(24)}` } });
    for (let i = 0; i < 40 && !seen.some((x) => x.url === "/_s/v1/server"); i++) await new Promise((r) => setTimeout(r, 25));
    const batches = () => seen.filter((x) => x.url === "/_s/v1/server").length;
    expect(batches()).toBe(1);
    for (let i = 0; i < 5; i++) await fetch(`${base}/docs/b-${i}`, { headers: { cookie: `_s=${"a".repeat(24)}` } });
    await new Promise((r) => setTimeout(r, 30));
    await mw.flush();
    expect(batches()).toBe(1); // nothing more sent while refused
    expect(String(errors[0])).toContain("429");
  });
});

