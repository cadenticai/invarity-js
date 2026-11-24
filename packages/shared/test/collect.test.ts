// collect settings (shared by the SDK, @re-detect/node and the Next.js helpers) and path traits.
import { describe, expect, it } from "vitest";
import {
  collectAttributes,
  collectReport,
  DEFAULT_COLLECT,
  normalizeEndpoint,
  parseCollectReport,
  parsePathTraits,
  pathTraits,
  requestKind,
  resolveCollect,
  skipMatcher,
  watchworthy,
} from "../src/index.js";

describe("resolveCollect", () => {
  it("defaults to masked pages, hashed addresses, behavior and summaries on, nothing skipped", () => {
    expect(resolveCollect(undefined)).toEqual({ pages: "masked", addresses: "hashed", behavior: true, requests: true, skip: [] });
    expect(resolveCollect({})).toEqual(DEFAULT_COLLECT);
  });

  it("takes every documented value, and attribute strings from the script tag", () => {
    expect(resolveCollect({ pages: "off", addresses: "off", behavior: false, requests: false, skip: ["/account/*"] })).toEqual({
      pages: "off",
      addresses: "off",
      behavior: false,
      requests: false,
      skip: ["/account/*"],
    });
    expect(resolveCollect({ pages: "hashed", behavior: "off", skip: " /a/*, /b ,," })).toMatchObject({ pages: "hashed", behavior: false, skip: ["/a/*", "/b"] });
    expect(resolveCollect({ behavior: "on" }).behavior).toBe(true);
  });

  it("replaces anything it can't use with the default and says so, never throwing", () => {
    const warnings: string[] = [];
    const out = resolveCollect({ pages: "secret", addresses: true, behavior: "maybe", skip: ["relative", "/ok", "/a,b", 7, "/" + "x".repeat(300)] }, (m) => warnings.push(m));
    expect(out).toEqual({ ...DEFAULT_COLLECT, skip: ["/ok"] });
    expect(warnings).toHaveLength(7);
    expect(resolveCollect("off" as never, (m) => warnings.push(m))).toEqual(DEFAULT_COLLECT);
    expect(resolveCollect({ skip: Array.from({ length: 60 }, (_, i) => `/p${i}`) }).skip).toHaveLength(50);
  });
});

describe("skipMatcher", () => {
  it("matches globs: * is anything, a trailing /* also covers the bare path, query and fragment ignored", () => {
    const skip = skipMatcher(["/account/*", "/billing", "/docs/*/private", "/a.b"]);
    for (const p of ["/account", "/account/", "/account/settings/2fa", "/billing", "/billing?x=1", "/docs/v2/private", "/docs/a/b/private", "/a.b#top"]) expect(skip(p)).toBe(true);
    for (const p of ["/accounts", "/billing/history", "/docs/v2/public", "/axb", "/", "/my/account"]) expect(skip(p)).toBe(false);
    expect(skipMatcher([])("/anything")).toBe(false);
  });
});

describe("collectAttributes and reports", () => {
  it("names only what differs from the defaults", () => {
    expect(collectAttributes(resolveCollect({}))).toEqual({});
    expect(collectAttributes(resolveCollect({ pages: "hashed", addresses: "off", behavior: false, requests: false, skip: ["/a/*", "/b"] }))).toEqual({
      "data-pages": "hashed",
      "data-addresses": "off",
      "data-behavior": "off",
      "data-skip": "/a/*,/b",
    });
  });

  it("round-trips the report and rejects anything malformed", () => {
    const r = collectReport(resolveCollect({ pages: "off", behavior: false }));
    expect(r).toEqual({ pages: "off", addresses: "hashed", behavior: false });
    expect(parseCollectReport(r)).toEqual(r);
    for (const bad of [null, "off", { pages: "off" }, { ...r, pages: "nope" }, { ...r, behavior: "no" }]) expect(parseCollectReport(bad)).toBeUndefined();
  });
});

describe("path traits", () => {
  it("say what a path is without the path: kind, and well-known names only", () => {
    expect(pathTraits("/orders/12345")).toEqual({ kind: "document" });
    expect(pathTraits("/api/orders/12345?x=1")).toEqual({ kind: "api" });
    expect(pathTraits("/orders?_rsc=1x")).toEqual({ kind: "rsc" });
    expect(pathTraits("/orders", true)).toEqual({ kind: "rsc" });
    expect(pathTraits("/.git/HEAD")).toEqual({ kind: "document", family: ".git" });
    expect(pathTraits("/admin/users/77")).toEqual({ kind: "document", family: "admin" });
    expect(pathTraits("/wp-login.php")).toEqual({ kind: "document", family: "wp-login" });
    expect(pathTraits("/Sitemap-products.xml")).toEqual({ kind: "static", discovery: "/sitemap-products.xml" });
    expect(pathTraits("/static/app.3f9a.js.map")).toEqual({ kind: "static", map: true });
    expect(pathTraits("/static/app.js")).toEqual({ kind: "static", script: true });
    expect(pathTraits("/favicon.ico")).toEqual({ kind: "static", auto: true });
    expect(pathTraits(`/${"ab12".repeat(9)}`)).toEqual({ kind: "document", random: true });
    expect(requestKind("/about.html")).toBe("document");
  });

  it("judge watchworthiness exactly as the path would", () => {
    const fp = { userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36", acceptLanguage: "en", secFetchMode: "navigate" };
    for (const [path, status] of [["/.env", 200], ["/robots.txt", 200], ["/app.js.map", 200], ["/nope", 404], ["/favicon.ico", 404], ["/page", 200]] as const) {
      expect(watchworthy({ ...fp, path: "", status, traits: pathTraits(path) })).toBe(watchworthy({ ...fp, path, status }));
    }
  });

  it("from the wire, keep only well-formed fields: no made-up discovery files", () => {
    expect(parsePathTraits({ kind: "api", family: "ADMIN", map: true, random: "yes", path: "/secret" })).toEqual({ kind: "api", family: "admin", map: true });
    expect(parsePathTraits({ kind: "document", discovery: "/orders/123" })).toEqual({ kind: "document" });
    expect(parsePathTraits({ kind: "page" })).toBeUndefined();
    expect(parsePathTraits(null)).toBeUndefined();
  });
});

describe("normalizeEndpoint", () => {
  it("masks emails, percent-encoded or not", () => {
    expect(normalizeEndpoint("/u/jo@example.com/orders/12")).toBe("/u/:email/orders/:n");
    expect(normalizeEndpoint("/u/jo%40example.com")).toBe("/u/:email");
  });
});
