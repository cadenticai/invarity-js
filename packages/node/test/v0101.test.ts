// 0.10.1: address claims never touch a person's browser, case- and backslash-safe protections, Express's
// trust proxy, the script compressed through the middleware, and a key-less passthrough that keeps verdicts.
import { createHmac } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { brotliDecompressSync } from "node:zlib";
import { parseSiteKey } from "@re-detect/shared";
import { afterEach, describe, expect, it } from "vitest";
import { reguard } from "../src/index.js";
import { reguardFetch } from "../src/fetch.js";
import { claim, testKey } from "../src/testing.js";

const key = testKey("shop");
const secret = parseSiteKey(key)!.secret;
const CHROME = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36";
const PERSON = { "user-agent": CHROME, "accept-language": "en-US,en;q=0.9", "sec-fetch-dest": "document", "sec-fetch-mode": "navigate", accept: "text/html" };
const hashOf = (address: string) => createHmac("sha256", secret).update(`visitor:${address}`).digest("base64url").slice(0, 22);

const servers: Array<ReturnType<typeof createServer>> = [];
afterEach(() => servers.splice(0).forEach((s) => s.close()));
async function listen(handler: (req: IncomingMessage, res: ServerResponse) => void): Promise<string> {
  const server = createServer(handler);
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

describe("claims about an address", () => {
  it("block the tools on it, never a person's browser on it (even its first page, before its own verdict)", async () => {
    const flagged = hashOf("203.0.113.9");
    let replied = false;
    const fetchImpl = (async (input: string | URL | Request) => {
      if (String(input).endsWith("/_s/v1/server")) {
        replied = true;
        return Response.json({ flagged: { visitors: [{ visitor: flagged, claims: [claim("automated_exploration")] }] } });
      }
      return new Response("{}", { status: 404 });
    }) as typeof fetch;
    const rg = reguardFetch({ key, fetch: fetchImpl, block: true, logger: false });
    const from = (headers: Record<string, string>) => new Request("https://shop.example/pricing", { headers: { "x-forwarded-for": "203.0.113.9", ...headers } });
    // A scanner on the address: reported at once (a tool's request), and the reply flags its address.
    const scan = from({ "user-agent": "curl/8.7.1" });
    await rg.handle(scan);
    rg.record(scan, new Response("nope", { status: 404 }));
    for (let i = 0; i < 50 && !replied; i++) await new Promise((r) => setTimeout(r, 10));
    await rg.flush();
    expect((await rg.handle(from({ "user-agent": "curl/8.7.1" })))?.status).toBe(429);
    expect(await rg.handle(from(PERSON))).toBeUndefined(); // a person behind the same office address
    expect((await rg.handle(from({ "sec-fetch-dest": "document" })))?.status).toBe(429); // one added header isn't a browser
  });
});

describe("protections", () => {
  it("ignore case and read a backslash as a slash; exemptions stay exact", async () => {
    const mw = reguard({ key, logger: false, collect: { requests: false }, block: { require: ["/api/*"], allow: ["/webhooks/*"] } });
    const base = await listen((req, res) => mw(req as never, res, () => res.end("app")));
    const status = async (path: string) => (await fetch(`${base}${path}`)).status;
    expect(await status("/api/items")).toBe(429);
    expect(await status("/API/items")).toBe(429); // Express routes this to /api/items by default
    expect(await status("/api%5Citems")).toBe(429); // URL parsers read \ as /
    expect(await status("/WEBHOOKS/../api/items")).toBe(429); // an exemption needs an exact match of both forms
    await mw.close();
  });
});

describe("Express's trust proxy", () => {
  it("set to true can't hand a client its own address: Reguard reads the chain itself", async () => {
    const mw = reguard({ key, logger: false, collect: { requests: false }, block: { pace: { documents: { burst: 2, perSecond: 0.001 } } } });
    const base = await listen((req, res) => {
      // What Express does with `trust proxy: true`: req.ip is the leftmost X-Forwarded-For entry.
      const r = req as IncomingMessage & { app?: { get(k: string): unknown }; ip?: string };
      r.app = { get: (k: string) => (k === "trust proxy" ? true : undefined) };
      r.ip = String(req.headers["x-forwarded-for"] ?? "").split(",")[0]!.trim();
      res.setHeader("content-type", "text/html");
      mw(req as never, res, () => res.end("<html><head></head><body>page</body></html>"));
    });
    const codes: number[] = [];
    for (let i = 0; i < 5; i++) codes.push((await fetch(`${base}/docs/${i}`, { headers: { "x-forwarded-for": `6.6.6.${i}, 203.0.113.50` } })).status);
    expect(codes.filter((c) => c === 429).length).toBeGreaterThan(0); // paced on 203.0.113.50, whatever the left says
    await mw.close();
  });
});

describe("the script through the middleware", () => {
  it("goes out compressed for browsers that accept it, compressed once per release", async () => {
    const script = `/* reguard */${"x".repeat(5000)}`;
    let upstream = 0;
    const fetchImpl = (async () => {
      upstream++;
      return new Response(script, { status: 200, headers: { "content-type": "text/javascript; charset=utf-8", etag: 'W/"release-1"' } });
    }) as typeof fetch;
    const mw = reguard({ key, logger: false, collect: { requests: false }, fetch: fetchImpl });
    const base = await listen((req, res) => mw(req as never, res, () => res.end("app")));
    const raw = async (encoding: string) => {
      const res = await new Promise<IncomingMessage>((r) => {
        const u = new URL(`${base}/_s/sdk.js`);
        const http = require("node:http") as typeof import("node:http");
        http.get({ host: u.hostname, port: u.port, path: u.pathname, headers: { "accept-encoding": encoding } }, r);
      });
      const chunks: Buffer[] = [];
      for await (const c of res) chunks.push(c as Buffer);
      return { encoding: res.headers["content-encoding"], body: Buffer.concat(chunks) };
    };
    const br = await raw("gzip, deflate, br");
    expect(br.encoding).toBe("br");
    expect(brotliDecompressSync(br.body).toString()).toBe(script);
    expect(br.body.length).toBeLessThan(script.length / 4);
    expect((await raw("identity")).body.toString()).toBe(script);
    expect(upstream).toBe(2);
    await mw.close();
  });
});

describe("without a key", () => {
  it("passes through and keeps a verdict an outer middleware already set", async () => {
    const inner = reguard({ key: "", logger: false });
    const base = await listen((req, res) => {
      (req as IncomingMessage & { reguard?: unknown }).reguard = { visitor: "vis_outer_instance_set_this" };
      inner(req as never, res, () => res.end(JSON.stringify((req as IncomingMessage & { reguard?: unknown }).reguard)));
    });
    expect(await (await fetch(`${base}/x`)).json()).toEqual({ visitor: "vis_outer_instance_set_this" });
    await inner.close();
  });
});
