// reguard() 0.8: trusted addresses, canonical paths, startup checks, decisions (dry run, allow,
// respond, onBlock), require's preflight and fail-open, key rotation, status and the tag helpers.
import { createHmac } from "node:crypto";
import { createServer, request as httpRequest, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { formatSiteKey, signVerdict, type VerdictPayload } from "@re-detect/shared";
import { afterEach, beforeAll, afterAll, describe, expect, it } from "vitest";
import { type Decision, defaultBlockResponse, reguard, type ReguardMiddleware, type ReguardOptions, type ReguardRequest } from "../src/index.js";
import { reguardMiddleware } from "../src/next.js";

const SECRET = "v08-secret_abc";
const OLD = "v08-old-secret_xyz";
const KEY = formatSiteKey("shop", 2, SECRET);
const OLD_KEY = formatSiteKey("shop", 1, OLD);
const SID = "a".repeat(24);
const verdict = (claims: VerdictPayload["claims"], secret = SECRET, sid = SID) =>
  signVerdict(secret, { v: 1, sid, site: "shop", outcome: claims.length ? "review" : "insufficient_evidence", claims, exp: Date.now() + 10 * 60_000 });
const claim = { rule: "extraction.claim.session_lifted_plus_enumeration", label: "unauthorized_extraction" as const, stage: "candidate" as const };
const flagged = async () => `_s=${SID}; _sv=${await verdict([claim])}`;
const clean = async (secret = SECRET) => `_s=${SID}; _sv=${await verdict([], secret)}`;

const seen: Array<{ url: string; body: string }> = [];
let serverStatus = 200;
let collector: Server;
let collectorUrl = "";
beforeAll(async () => {
  collector = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    seen.push({ url: req.url ?? "", body: Buffer.concat(chunks).toString("utf8") });
    if (req.url === "/_s/v1/server") {
      res.statusCode = serverStatus;
      res.setHeader("content-type", "application/json");
      res.end("{}");
      return;
    }
    res.setHeader("content-type", "text/javascript");
    res.end("/* sdk */");
  });
  await new Promise<void>((r) => collector.listen(0, "127.0.0.1", r));
  collectorUrl = `http://127.0.0.1:${(collector.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((r) => collector.close(() => r())));

type Handler = (req: ReguardRequest, res: ServerResponse) => void;
let app: Server | undefined;
let mw: ReguardMiddleware | undefined;
afterEach(async () => {
  await mw?.close();
  mw = undefined;
  seen.length = 0;
  serverStatus = 200;
  if (app) await new Promise<void>((r) => app!.close(() => r()));
  app = undefined;
});
const page: Handler = (req, res) => {
  if (req.url?.includes("/api/") || req.url?.includes("/webhooks/")) {
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ ok: true, decision: req.reguardDecision?.reason ?? null, source: req.reguard?.source ?? null }));
    return;
  }
  res.setHeader("content-type", "text/html");
  res.end("<html><head><title>x</title></head><body>page</body></html>");
};
async function serve(options: ReguardOptions, handler: Handler = page): Promise<string> {
  mw = reguard({ key: KEY, collector: collectorUrl, logger: false, flushIntervalMs: 20, ...options });
  const m = mw;
  app = createServer((req, res) => m(req, res, () => handler(req as ReguardRequest, res)));
  await new Promise<void>((r) => app!.listen(0, "127.0.0.1", r));
  return `http://127.0.0.1:${(app.address() as AddressInfo).port}`;
}
const until = async (ok: () => boolean) => {
  for (let i = 0; i < 60 && !ok(); i++) await new Promise((r) => setTimeout(r, 20));
};

describe("startup checks", () => {
  it("throws ReguardConfigError with the option's path and a stable code", () => {
    const cases: Array<[unknown, string, string]> = [
      [{ forward: false }, "forward", "removed_option"],
      [{ flush_interval_ms: 5 }, "flush_interval_ms", "unknown_option"],
      [{ block: { minStage: "alerts" } }, "block.minStage", "invalid_value"],
      [{ block: { labels: [] } }, "block.labels", "empty_list"],
      [{ block: { labels: ["bots"] } }, "block.labels", "invalid_value"],
      [{ block: { pace: { documents: { perSecond: 0 } } } }, "block.pace.documents.perSecond", "out_of_range"],
      [{ block: { dryRun: ["everything"] } }, "block.dryRun", "invalid_value"],
      [{ block: { status: 200 } }, "block.status", "out_of_range"],
      [{ ignore: (p: string) => p === "/x" }, "ignore", "invalid_type"],
      [{ clientIp: "first" }, "clientIp", "invalid_type"],
      [{ clientIp: { hops: 0 } }, "clientIp", "invalid_value"],
      [{ cookieDomain: "not a domain" }, "cookieDomain", "invalid_value"],
      [{ timeoutMs: 0 }, "timeoutMs", "out_of_range"],
      [{ previousKey: "rgk.other.v1.abc" }, "previousKey", "invalid_value"],
    ];
    for (const [options, option, code] of cases) expect(() => reguard({ key: KEY, logger: false, ...(options as ReguardOptions) }), JSON.stringify(options)).toThrow(expect.objectContaining({ option, code }));
    expect(() => reguard({ key: KEY, flush_interval_ms: 5 } as never)).toThrow(/did you mean flushIntervalMs/);
    expect(() => reguardMiddleware({ block: { require: ["/api/*"] } as never })).toThrow(expect.objectContaining({ option: "block.require" }));
  });
  it("merges a partial pace rate with the defaults instead of breaking it", async () => {
    const base = await serve({ block: { pace: { documents: { burst: 2 } } } });
    const tool = { "x-forwarded-for": "198.51.100.40" };
    const s: number[] = [];
    for (let i = 0; i < 3; i++) s.push((await fetch(`${base}/docs/${i}`, { headers: tool })).status);
    expect(s).toEqual([200, 200, 429]);
  });
});

describe("visitor addresses", () => {
  it("can't be dodged by rotating the left of X-Forwarded-For: the entry your proxy appended counts", async () => {
    const base = await serve({ block: { pace: { documents: { burst: 2, perSecond: 0.001 } } } });
    const s: number[] = [];
    for (let i = 0; i < 4; i++) s.push((await fetch(`${base}/docs/${i}`, { headers: { "x-forwarded-for": `6.6.6.${i}, 203.0.113.60` } })).status);
    expect(s).toEqual([200, 200, 429, 429]);
  });
  it("signs the resolved address on /_s/* (never the spoofed one)", async () => {
    const base = await serve({});
    await fetch(`${base}/_s/sdk.js`, { headers: { "x-forwarded-for": "6.6.6.6, 203.0.113.61" } });
    const mac = createHmac("sha256", SECRET).update("visitor:203.0.113.61").digest("base64url").slice(0, 22);
    expect(seen.find((x) => x.url === "/_s/sdk.js")).toBeDefined();
    const got = await new Promise<string>((resolve) => {
      const s = createServer((req, res) => {
        resolve(String(req.headers["x-reguard-visitor"]));
        res.end();
      });
      s.listen(0, "127.0.0.1", async () => {
        const port = (s.address() as AddressInfo).port;
        const m = reguard({ key: KEY, collector: `http://127.0.0.1:${port}`, logger: false });
        const a = createServer((req, res) => m(req, res, () => res.end()));
        a.listen(0, "127.0.0.1", async () => {
          await fetch(`http://127.0.0.1:${(a.address() as AddressInfo).port}/_s/sdk.js`, { headers: { "x-forwarded-for": "6.6.6.6, 203.0.113.61" } });
          a.close();
          s.close();
          await m.close();
        });
      });
    });
    expect(got.split(".")[0]).toBe(mac);
  });
});

describe("canonical paths", () => {
  it("require and source-map denial see the decoded path too", async () => {
    const base = await serve({ block: { require: ["/api/*"] } });
    expect((await fetch(`${base}/%61pi/items`)).status).toBe(429);
    expect((await fetch(`${base}/static/app.js%2Emap`)).status).toBe(404);
    expect((await fetch(`${base}/x/..%2Fapi/items`)).status).toBe(429);
  });
  it("cuts absolute-form targets to their path", async () => {
    const base = await serve({ block: { require: ["/api/*"] } });
    const { port } = new URL(base);
    const status = await new Promise<number>((resolve) => {
      httpRequest({ host: "127.0.0.1", port, path: "http://shop.example/api/items", method: "GET" }, (res) => {
        res.resume();
        resolve(res.statusCode ?? 0);
      }).end();
    });
    expect(status).toBe(429);
  });
});

describe("decisions", () => {
  it("dry run: decides, reports and calls onBlock, but the app answers; maps stay served", async () => {
    const got: Decision[] = [];
    const base = await serve({ block: { dryRun: true, onBlock: (d) => got.push(d) } });
    const r = await fetch(`${base}/api/items`, { headers: { cookie: await flagged() } });
    expect(r.status).toBe(200);
    expect(await r.json()).toMatchObject({ ok: true, decision: "flagged" });
    expect(got).toHaveLength(1);
    expect(got[0]).toMatchObject({ reason: "flagged", dryRun: true, status: 429, retryAfter: 120, path: "/api/items" });
    await until(() => seen.some((x) => x.url === "/_s/v1/server" && x.body.includes('"dryRun":true')));
    expect(seen.find((x) => x.url === "/_s/v1/server")!.body).toContain('"decision":{"reason":"flagged","dryRun":true}');
    expect(mw!.status().blocking).toBe("dry run");
    expect((await fetch(`${base}/static/x.js.map`)).status).toBe(200); // only denied while enforcing
  });
  it("dry run per reason: enforce flagged visitors while require only reports", async () => {
    const base = await serve({ block: { require: ["/api/*"], dryRun: ["require"] } });
    expect((await fetch(`${base}/api/items`)).status).toBe(200);
    expect((await fetch(`${base}/api/items`, { headers: { cookie: await flagged() } })).status).toBe(429);
    expect(mw!.status().blocking).toBe("partial dry run");
  });
  it("allow: exempt paths (both forms must match), and allowIf", async () => {
    const base = await serve({ block: { allow: ["/webhooks/*"], allowIf: (req) => req.headers["x-internal"] === "yes" } });
    const cookie = await flagged();
    expect((await fetch(`${base}/webhooks/stripe`, { headers: { cookie } })).status).toBe(200);
    expect((await fetch(`${base}/webhooks/..%2Fapi/x`, { headers: { cookie } })).status).toBe(429);
    expect((await fetch(`${base}/api/x`, { headers: { cookie, "x-internal": "yes" } })).status).toBe(200);
    expect((await fetch(`${base}/api/x`, { headers: { cookie } })).status).toBe(429);
  });
  it("respond: your own answer; the default when it throws or doesn't answer", async () => {
    const base = await serve({
      block: {
        respond: (req, res, d) => {
          if (req.url?.includes("throw")) throw new Error("boom");
          if (req.url?.includes("silent")) return;
          res.statusCode = 403;
          res.setHeader("content-type", "application/json");
          res.end(JSON.stringify({ blocked: d.reason }));
        },
      },
    });
    const cookie = await flagged();
    const mine = await fetch(`${base}/api/a`, { headers: { cookie } });
    expect(mine.status).toBe(403);
    expect(await mine.json()).toEqual({ blocked: "flagged" });
    for (const p of ["/api/throw", "/api/silent"]) {
      const r = await fetch(`${base}${p}`, { headers: { cookie } });
      expect(r.status).toBe(429);
      expect(await r.json()).toMatchObject({ code: "reguard.blocked" });
    }
  });
  it("the default answers carry stable codes and Retry-After", async () => {
    const base = await serve({ block: { require: ["/api/*"] } });
    const r = await fetch(`${base}/api/items`);
    expect(r.status).toBe(429);
    expect(r.headers.get("retry-after")).toBe("5");
    expect(await r.json()).toMatchObject({ code: "reguard.require" });
    const pageLoad = await fetch(`${base}/api/items`, { headers: { accept: "text/html" } });
    expect(await pageLoad.text()).toContain("Reload the page to continue");
    expect(typeof defaultBlockResponse).toBe("function");
  });
});

describe("require", () => {
  it("never judges a CORS preflight", async () => {
    const base = await serve({ block: { require: ["/api/*"] } });
    const r = await fetch(`${base}/api/items`, { method: "OPTIONS", headers: { "access-control-request-method": "POST", origin: "https://app.example" } });
    expect(r.status).toBe(200);
  });
  it("stays open while Reguard can't take summaries (failing, rejected key, plan paused)", async () => {
    serverStatus = 503;
    const base = await serve({ block: { require: ["/api/*"] } });
    expect((await fetch(`${base}/api/items`, { headers: { cookie: `_s=${SID}` } })).status).toBe(429);
    await until(() => seen.some((x) => x.url === "/_s/v1/server"));
    await until(() => mw!.status().collector === "failing");
    expect(mw!.status()).toMatchObject({ collector: "failing", failOpen: true });
    expect((await fetch(`${base}/api/items`)).status).toBe(200);
  });
});

describe("keys, status and logs", () => {
  it("accepts verdicts signed with the previous key during a rotation", async () => {
    const base = await serve({ previousKey: OLD_KEY });
    const r = await fetch(`${base}/api/x`, { headers: { cookie: await clean(OLD) } });
    expect(await r.json()).toMatchObject({ source: "browser" });
  });
  it("reports status for health endpoints", async () => {
    await serve({ block: true });
    expect(mw!.status()).toMatchObject({ enabled: true, site: "shop", keyFingerprint: expect.stringMatching(/^[\w-]{8}$/), collector: "ok", failOpen: false, blocking: "on" });
    expect(reguard({ logger: false }).status()).toMatchObject({ enabled: false, collector: "off" });
  });
  it("says loudly when Reguard rejects the key, once", async () => {
    serverStatus = 401;
    const lines: string[] = [];
    mw = reguard({ key: KEY, collector: collectorUrl, flushIntervalMs: 20, logger: { warn: (m) => lines.push(m), error: (m) => lines.push(m) } });
    const m = mw;
    app = createServer((req, res) => m(req, res, () => page(req as ReguardRequest, res)));
    await new Promise<void>((r) => app!.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(app.address() as AddressInfo).port}`;
    await fetch(`${base}/docs/a`, { headers: { cookie: `_s=${SID}` } });
    await until(() => lines.length > 0);
    expect(lines.filter((l) => l.includes("rejected REGUARD_KEY"))).toHaveLength(1);
    expect(mw.status().collector).toBe("rejected");
  });
  it("tells a missing key from a malformed one", () => {
    const lines: string[] = [];
    const logger = { warn: (m: string) => lines.push(m), error: (m: string) => lines.push(m) };
    reguard({ key: '"rgk.shop.v1.abc"', logger });
    expect(lines.join("\n")).toMatch(/isn't a Reguard key.*quotes/);
  });
});

describe("tags and verdict sources", () => {
  it("scriptTag(), a CSP nonce picked up from the page's policy, and cookieDomain", async () => {
    const base = await serve({ cookieDomain: ".Example.com" }, (_req, res) => {
      res.setHeader("content-type", "text/html");
      res.setHeader("content-security-policy", "default-src 'self'; script-src 'self' 'nonce-r4nd0m'");
      res.end("<html><head></head><body></body></html>");
    });
    const html = await (await fetch(base, { headers: { accept: "text/html" } })).text();
    expect(html).toContain('<script async src="/_s/sdk.js" data-site="shop" data-cookie-domain="example.com" nonce="r4nd0m"></script>');
    expect(mw!.scriptTag({ nonce: "abc" })).toBe('<script async src="/_s/sdk.js" data-site="shop" data-cookie-domain="example.com" nonce="abc"></script>');
  });
});
