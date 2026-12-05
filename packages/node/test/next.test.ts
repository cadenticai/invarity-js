// reguard/next: the middleware serves /_s/* and reports its decisions, edge-safe verdicts, script props.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { formatSiteKey, signVerdict } from "@re-detect/shared";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ReguardConfigError, reguardMiddleware, reguardScriptProps, reguardVerdict, withReguard } from "../src/next.js";

const SECRET = "next-secret_xyz";
const KEY = formatSiteKey("shop", 2, SECRET);

// Every test talks to a fake collector: nothing here reaches the network.
type Call = { url: string; method: string; headers: Headers; body: string };
let calls: Call[] = [];
let answer: (url: string) => Response = () => new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
beforeEach(() => {
  calls = [];
  vi.stubGlobal("fetch", async (input: string | URL | Request, init: RequestInit = {}) => {
    const url = String(input);
    calls.push({ url, method: init.method ?? "GET", headers: new Headers(init.headers), body: typeof init.body === "string" ? init.body : "" });
    return answer(url);
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
  answer = () => new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
});
const summaries = () => calls.filter((c) => c.url.endsWith("/_s/v1/server")).flatMap((c) => (JSON.parse(c.body) as { events: Array<Record<string, unknown>> }).events);
/** Next's NextFetchEvent: what the middleware hands to waitUntil, awaited. */
const nextEvent = () => {
  const pending: Promise<unknown>[] = [];
  return { waitUntil: (p: Promise<unknown>) => void pending.push(p), settled: async () => { await new Promise((r) => setTimeout(r, 0)); await Promise.all(pending); } };
};

describe("withReguard", () => {
  it("publishes the site id from REGUARD_KEY for pages rendered without it, and changes nothing else", () => {
    const rewrites = async () => [{ source: "/blog/:slug", destination: "/news/:slug" }];
    const cfg = withReguard({ reactStrictMode: true, rewrites, env: { A: "1" } }, { key: KEY });
    expect(cfg.env).toEqual({ A: "1", NEXT_PUBLIC_REGUARD_SITE: "shop" });
    expect(cfg.rewrites).toBe(rewrites);
    expect(cfg.reactStrictMode).toBe(true);
    expect("rewrites" in withReguard({}, { key: KEY })).toBe(false); // no route of its own: the middleware serves /_s/*
  });

  it("takes the site id itself, for builds that don't have the key", () => {
    expect(withReguard({}, { site: "shop-example-com" })).toEqual({ env: { NEXT_PUBLIC_REGUARD_SITE: "shop-example-com" } });
    const mine = { poweredByHeader: false };
    expect(withReguard(mine)).toBe(mine); // nothing to publish: unchanged
  });

  it("wraps a config function", async () => {
    const fn = withReguard(async (phase: string) => ({ env: { phase } }), { key: KEY });
    expect((await fn("phase-production-build")).env).toEqual({ phase: "phase-production-build", NEXT_PUBLIC_REGUARD_SITE: "shop" });
  });

  it("points collector at the middleware, and refuses a site id it can't use", () => {
    expect(() => withReguard({}, { collector: "https://x.example" } as never)).toThrow(/reguardMiddleware\(\) serves \/_s\/\*/);
    expect(() => withReguard({}, { site: "shop example" })).toThrow(ReguardConfigError);
  });
});

describe("reguardVerdict", () => {
  it("verifies the verdict from a standard Request with WebCrypto", async () => {
    const sid = "c".repeat(24);
    const token = await signVerdict(SECRET, {
      v: 1,
      sid,
      site: "shop",
      outcome: "insufficient_evidence",
      claims: [{ rule: "rea.claim.x", label: "rea", stage: "candidate" }],
      exp: Date.now() + 60_000,
    });
    const request = new Request("https://shop.example/api/answers", { headers: { cookie: `theme=dark; _s=${sid}; _sv=${token}` } });
    const v = await reguardVerdict(request, { key: KEY });
    expect(v?.sid).toBe(sid);
    expect(v?.flagged({ labels: ["rea"] })).toBe(true);
    expect(await reguardVerdict(new Request("https://shop.example/"), { key: KEY })).toBeNull();
    expect(await reguardVerdict(request, { key: formatSiteKey("shop", 2, "another-secret") })).toBeNull();
    expect(await reguardVerdict(request, { key: "" })).toBeNull();
  });

  it("reads REGUARD_KEY when no key is passed", async () => {
    const saved = process.env.REGUARD_KEY;
    process.env.REGUARD_KEY = KEY;
    try {
      expect(await reguardVerdict(new Request("https://shop.example/"))).toBeNull();
      expect(reguardScriptProps()).toEqual({ src: "/_s/sdk.js", async: true, referrerPolicy: "origin", "data-site": "shop" });
    } finally {
      if (saved === undefined) delete process.env.REGUARD_KEY;
      else process.env.REGUARD_KEY = saved;
    }
  });
});

describe("reguardMiddleware", () => {
  const sid = "d".repeat(24);
  const flaggedCookie = async () =>
    `_s=${sid}; _sv=${await signVerdict(SECRET, {
      v: 1,
      sid,
      site: "shop",
      outcome: "insufficient_evidence",
      claims: [{ rule: "extraction.claim.x", label: "unauthorized_extraction", stage: "candidate" }],
      exp: Date.now() + 60_000,
    })}`;
  const req = (path: string, headers: Record<string, string> = {}) => new Request(`https://shop.example${path}`, { headers });

  it("answers flagged visitors with 429: a short page for page loads, JSON otherwise", async () => {
    const mw = reguardMiddleware({ block: true, key: KEY });
    const cookie = await flaggedCookie();
    const page = (await mw(req("/pricing", { cookie, accept: "text/html,application/xhtml+xml" })))!;
    expect(page.status).toBe(429);
    expect(page.headers.get("retry-after")).toBe("120");
    expect(page.headers.get("content-type")).toContain("text/html");
    expect(await page.text()).toContain("Please slow down");
    const api = (await mw(req("/api/answers", { cookie, accept: "application/json" })))!;
    expect(api.status).toBe(429);
    expect(api.headers.get("retry-after")).toBe("120");
    expect((await api.json()) as { error: string }).toHaveProperty("error");
  });

  it("lets everyone else through", async () => {
    const mw = reguardMiddleware({ block: true, key: KEY });
    const cookie = await flaggedCookie();
    expect(await mw(req("/api/answers"))).toBeUndefined(); // no verdict
    expect(await mw(req("/api/answers", { cookie: `_s=${sid}; _sv=v1.forged.sig` }))).toBeUndefined();
    expect(await reguardMiddleware({ key: KEY })(req("/api/answers", { cookie }))).toBeUndefined(); // block off
  });

  it("serves /_s/* from Reguard (never blocked), keeping the visitor's cookies and sign-in headers on your server", async () => {
    answer = () => new Response("/* sdk */", { status: 200, headers: { "content-type": "text/javascript", etag: 'W/"abc"', "set-cookie": "_s=new; Path=/" } });
    const mw = reguardMiddleware({ block: true, key: KEY });
    const cookie = `${await flaggedCookie()}; next-auth.session-token=SECRET`;
    const res = (await mw(
      req("/_s/sdk.js", {
        cookie,
        authorization: "Bearer SECRET",
        referer: "https://shop.example/account/orders?id=5",
        "x-forwarded-for": "203.0.113.7",
        "x-vercel-ip-city": "Paris",
        "if-none-match": 'W/"abc"',
      }),
    ))!;
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("/* sdk */");
    expect(res.headers.get("set-cookie")).toBe("_s=new; Path=/");
    const sent = calls.find((c) => c.url.endsWith("/_s/sdk.js"));
    expect(sent!.url).toBe("https://api.reguard.site/_s/sdk.js");
    expect(sent!.headers.get("cookie")).toBe(`_s=${sid}`);
    expect(sent!.headers.get("authorization")).toBeNull();
    expect(sent!.headers.get("referer")).toBe("https://shop.example/");
    expect(sent!.headers.get("x-forwarded-for")).toBeNull();
    expect(sent!.headers.get("x-vercel-ip-city")).toBeNull();
    expect(sent!.headers.get("if-none-match")).toBe('W/"abc"');
    expect(sent!.headers.get("x-reguard-site")).toMatch(/^shop\.[\w-]{16}$/);
    expect(sent!.headers.get("x-reguard-visitor")).toMatch(/^[\w-]{22}\.[\w-]{16}$/); // a keyed hash, never the address
    expect(summaries().filter((e) => String(e.url).includes("/_s/"))).toEqual([]); // the script's own traffic isn't summarized
  });

  it("reads the collector address when it starts, not when the app is built", async () => {
    vi.stubEnv("REGUARD_COLLECTOR", "https://collector.internal.example/");
    try {
      await reguardMiddleware({ key: KEY })(req("/_s/v1/init", { cookie: `_s=${sid}` }));
      expect(calls[0]!.url).toBe("https://collector.internal.example/_s/v1/init");
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("reports what it decided without seeing the response: a dry run's would-block, a block's answer", async () => {
    const cookie = await flaggedCookie();
    const dry = nextEvent();
    expect(await reguardMiddleware({ block: { dryRun: true }, key: KEY })(req("/pricing", { cookie, accept: "text/html" }), dry)).toBeUndefined();
    await dry.settled();
    const [would] = summaries();
    expect(would).toMatchObject({ sid, method: "GET", decision: { reason: "flagged", dryRun: true } });
    expect(would).not.toHaveProperty("status"); // the app answered; middleware never saw how
    calls = [];
    const live = nextEvent();
    expect((await reguardMiddleware({ block: true, key: KEY })(req("/pricing", { cookie }), live))?.status).toBe(429);
    await live.settled();
    expect(summaries()[0]).toMatchObject({ status: 429, decision: { reason: "flagged", dryRun: false } });
  });

  it("reports clients that don't present as a browser; a visitor with a session costs nothing", async () => {
    const mw = reguardMiddleware({ key: KEY });
    const e = nextEvent();
    await mw(req("/.env", { "user-agent": "python-requests/2.32", "x-forwarded-for": "203.0.113.7" }), e);
    await mw(req("/pricing", { cookie: `_s=${sid}`, "user-agent": "Mozilla/5.0 Chrome/142.0", accept: "text/html" }), e);
    await e.settled();
    expect(summaries().map((x) => x.method + (x.sid ? " with session" : ""))).toEqual(["GET"]);
    expect(summaries()[0]).toHaveProperty("visitor");
    calls = [];
    // A session lifted into a script: its cookie, a tool's client. Only the server sees this.
    const lifted = nextEvent();
    await reguardMiddleware({ key: KEY })(req("/api/items/7", { cookie: `_s=${sid}`, "user-agent": "python-requests/2.32.3", accept: "*/*" }), lifted);
    await lifted.settled();
    expect(summaries()).toEqual([expect.objectContaining({ sid, method: "GET", client: expect.objectContaining({ ua: "python-requests/2.32.3", hasCookie: true }) })]);
    calls = [];
    const off = nextEvent();
    await reguardMiddleware({ key: KEY, collect: { requests: false } })(req("/.env", { "user-agent": "curl/8.7" }), off);
    await off.settled();
    expect(summaries()).toEqual([]); // the site's choice holds
  });

  it("honours labels and status", async () => {
    const cookie = await flaggedCookie();
    expect(await reguardMiddleware({ block: { labels: ["rea"] }, key: KEY })(req("/x", { cookie }))).toBeUndefined();
    expect((await reguardMiddleware({ block: { labels: ["unauthorized_extraction"], status: 403 }, key: KEY })(req("/x", { cookie })))?.status).toBe(403);
  });
});

describe("reguardScriptProps", () => {
  it("gives <Script> the site id and never the secret, asking for the origin-only Referer", () => {
    const props = reguardScriptProps({ key: KEY });
    expect(props).toEqual({ src: "/_s/sdk.js", async: true, referrerPolicy: "origin", "data-site": "shop" });
    expect(JSON.stringify(props)).not.toContain(SECRET);
  });

  it("carries the site's data choices to the browser, only where they differ from the defaults", () => {
    expect(reguardScriptProps({ key: KEY, collect: { pages: "masked", addresses: "hashed", behavior: true } })).toEqual({
      src: "/_s/sdk.js",
      async: true,
      referrerPolicy: "origin",
      "data-site": "shop",
    });
    expect(reguardScriptProps({ key: KEY, collect: { pages: "off", addresses: "off", behavior: false, skip: ["/account/*", "/billing"] } })).toEqual({
      src: "/_s/sdk.js",
      async: true,
      referrerPolicy: "origin",
      "data-site": "shop",
      "data-pages": "off",
      "data-addresses": "off",
      "data-behavior": "off",
      "data-skip": "/account/*,/billing",
    });
  });

  it("refuses a value it can't use while developing; in production warns once and keeps the default", () => {
    expect(() => reguardScriptProps({ key: KEY, collect: { pages: "hash" as never } })).toThrow(/collect\.pages/);
    const env = process.env.NODE_ENV;
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      process.env.NODE_ENV = "production";
      expect(reguardScriptProps({ key: KEY, collect: { pages: "hash" as never } })["data-pages"]).toBeUndefined();
      expect(warn).toHaveBeenCalledWith(expect.stringContaining("collect.pages"));
    } finally {
      process.env.NODE_ENV = env;
      warn.mockRestore();
    }
  });
});

describe("edge runtime", () => {
  it("imports nothing Node-only (next.ts, its core and the shared package)", () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const files = [join(here, "../src/next.ts"), join(here, "../src/core.ts"), ...["index", "keys", "verdict", "exchange"].map((f) => join(here, `../../shared/src/${f}.ts`))];
    for (const f of files) expect(readFileSync(f, "utf8")).not.toMatch(/from\s+["']node:|require\(["']node:/);
  });
});

describe("reguardMiddleware: pace and source maps", () => {
  const req = (path: string, headers: Record<string, string> = {}) => new Request(`https://shop.example${path}`, { headers: { "x-forwarded-for": "203.0.113.7", ...headers } });
  it("paces pages for clients that don't present as a browser; browsers pass", async () => {
    const mw = reguardMiddleware({ block: { pace: { documents: { burst: 2, perSecond: 0.001 } } }, key: KEY });
    expect(await mw(req("/a"))).toBeUndefined();
    expect(await mw(req("/b"))).toBeUndefined();
    const paced = (await mw(req("/c")))!;
    expect(paced.status).toBe(429);
    expect(paced.headers.get("retry-after")).toBe("2");
    const person = { "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36", "accept-language": "en-US,en;q=0.9", "sec-fetch-dest": "document", "sec-fetch-mode": "navigate" };
    expect(await mw(req("/d", person))).toBeUndefined();
    expect((await mw(req("/d2", { "sec-fetch-dest": "document" })))?.status).toBe(429); // one added header doesn't make a browser
    expect(await mw(req("/e", { "x-forwarded-for": "198.51.100.1" }))).toBeUndefined(); // another address
  });
  it("denies source maps with block, serves them without", async () => {
    expect((await reguardMiddleware({ block: true, key: KEY })(req("/_next/static/chunks/app.js.map")))?.status).toBe(404);
    expect(await reguardMiddleware({ key: KEY })(req("/_next/static/chunks/app.js.map"))).toBeUndefined();
    expect(await reguardMiddleware({ block: true, key: KEY, sourceMaps: "allow" })(req("/x.js.map"))).toBeUndefined();
  });
});

