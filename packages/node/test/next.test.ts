// reguard/next: rewrites merged in every shape Next allows, edge-safe verdicts, script props.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { formatSiteKey, signVerdict } from "@re-detect/shared";
import { describe, expect, it, vi } from "vitest";
import { reguardMiddleware, reguardScriptProps, reguardVerdict, withReguard } from "../src/next.js";

const SECRET = "next-secret_xyz";
const KEY = formatSiteKey("shop", 2, SECRET);
const RULE = { source: "/_s/:path*", destination: "https://api.reguard.site/_s/:path*", basePath: false };
type Groups = { beforeFiles: unknown[]; afterFiles: unknown[]; fallback: unknown[] };
const rewritesOf = async (cfg: unknown) => ((await (cfg as { rewrites: () => Promise<Groups> }).rewrites()) as Groups);

describe("withReguard", () => {
  it("adds the /_s rewrite ahead of everything when there are no rewrites, keeping other settings", async () => {
    const cfg = withReguard({ reactStrictMode: true, images: { domains: ["x"] } });
    expect(cfg.reactStrictMode).toBe(true);
    expect(cfg.images).toEqual({ domains: ["x"] });
    expect(await rewritesOf(cfg)).toEqual({ beforeFiles: [RULE], afterFiles: [], fallback: [] });
  });

  it("keeps an array of rewrites (Next applies those after files)", async () => {
    const mine = [{ source: "/blog/:slug", destination: "/news/:slug" }];
    expect(await rewritesOf(withReguard({ rewrites: async () => mine }))).toEqual({ beforeFiles: [RULE], afterFiles: mine, fallback: [] });
  });

  it("keeps grouped rewrites, putting the rule first in beforeFiles", async () => {
    const groups = {
      beforeFiles: [{ source: "/a", destination: "/b" }],
      afterFiles: [{ source: "/c", destination: "/d" }],
      fallback: [{ source: "/:path*", destination: "https://old.example/:path*" }],
    };
    expect(await rewritesOf(withReguard({ rewrites: () => groups }))).toEqual({ ...groups, beforeFiles: [RULE, ...groups.beforeFiles] });
    expect(await rewritesOf(withReguard({ rewrites: async () => ({ fallback: groups.fallback }) }))).toEqual({ beforeFiles: [RULE], fallback: groups.fallback });
  });

  it("wraps a config function, and takes another collector", async () => {
    const fn = withReguard(async (phase: string) => ({ env: { phase }, rewrites: async () => [{ source: "/x", destination: "/y" }] }), {
      collector: "https://staging.reguard.example/",
    });
    const cfg = await fn("phase-production-build");
    expect(cfg.env).toEqual({ phase: "phase-production-build" });
    expect(await rewritesOf(cfg)).toEqual({
      beforeFiles: [{ source: "/_s/:path*", destination: "https://staging.reguard.example/_s/:path*", basePath: false }],
      afterFiles: [{ source: "/x", destination: "/y" }],
      fallback: [],
    });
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

  it("lets everyone else through, and never blocks /_s/*", async () => {
    const mw = reguardMiddleware({ block: true, key: KEY });
    const cookie = await flaggedCookie();
    expect(await mw(req("/api/answers"))).toBeUndefined(); // no verdict
    expect(await mw(req("/api/answers", { cookie: `_s=${sid}; _sv=v1.forged.sig` }))).toBeUndefined();
    expect(await mw(req("/_s/sdk.js", { cookie }))).toBeUndefined();
    expect(await mw(req("/_s/v1/beacon", { cookie }))).toBeUndefined();
    expect(await reguardMiddleware({ key: KEY })(req("/api/answers", { cookie }))).toBeUndefined(); // block off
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

  it("warns once about a value it can't use and keeps the default", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const bad = { pages: "secret" as never, skip: ["no-slash", "/ok/*"] };
      const props = reguardScriptProps({ key: KEY, collect: bad });
      reguardScriptProps({ key: KEY, collect: bad });
      expect(props["data-pages"]).toBeUndefined();
      expect(props["data-skip"]).toBe("/ok/*");
      expect(warn.mock.calls.map((c) => String(c[0]))).toEqual([
        '[reguard] collect.pages = "secret" isn\'t "masked", "hashed" or "off"; using the default',
        '[reguard] collect.skip = "no-slash" isn\'t a path that starts with "/" (at most 50 of them); using the default',
      ]);
    } finally {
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
    expect(await mw(req("/d", { "sec-fetch-dest": "document" }))).toBeUndefined();
    expect(await mw(req("/e", { "x-forwarded-for": "198.51.100.1" }))).toBeUndefined(); // another address
  });
  it("denies source maps with block, serves them without", async () => {
    expect((await reguardMiddleware({ block: true, key: KEY })(req("/_next/static/chunks/app.js.map")))?.status).toBe(404);
    expect(await reguardMiddleware({ key: KEY })(req("/_next/static/chunks/app.js.map"))).toBeUndefined();
    expect(await reguardMiddleware({ block: true, key: KEY, sourceMaps: "allow" })(req("/x.js.map"))).toBeUndefined();
  });
});

