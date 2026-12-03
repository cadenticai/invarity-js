import { describe, expect, it } from "vitest";
import { clientIpModeProblem, detectPlatform, isPublicIp, normalizeIp, resolveClientAddress } from "../src/address.js";

const req = (peer: string, headers: Record<string, string> = {}, framework?: string) => ({ peer, header: (n: string) => headers[n], framework });

describe("normalizeIp", () => {
  it("reads every form proxies write and rejects junk", () => {
    expect(normalizeIp("203.0.113.7")).toBe("203.0.113.7");
    expect(normalizeIp(" 203.0.113.7:51234 ")).toBe("203.0.113.7");
    expect(normalizeIp("::ffff:10.0.0.1")).toBe("10.0.0.1");
    expect(normalizeIp("[2001:DB8::1]:443")).toBe("2001:db8::1");
    expect(normalizeIp("2001:db8:0:0:0:0:0:1")).toBe("2001:db8::1");
    expect(normalizeIp("2001:db8::1:46532")).toBe("2001:db8::1"); // CloudFront-Viewer-Address, IPv6
    expect(normalizeIp("fe80::1%eth0")).toBe("fe80::1");
    expect(normalizeIp('"198.51.100.4"')).toBe("198.51.100.4");
    for (const junk of ["unknown", "_hidden", "010.0.0.1", "256.1.1.1", "1.2.3", "", "::1::2", "abc"]) expect(normalizeIp(junk)).toBeNull();
  });
  it("formats IPv6 like RFC 5952", () => {
    expect(normalizeIp("2001:0db8:0000:0000:0001:0000:0000:0001")).toBe("2001:db8::1:0:0:1");
    expect(normalizeIp("0:0:0:0:0:0:0:0")).toBe("::");
    expect(normalizeIp("1:0:0:2:0:0:0:3")).toBe("1:0:0:2::3");
  });
});

describe("isPublicIp", () => {
  it("knows private, shared, loopback and link-local ranges", () => {
    for (const a of ["10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::"]) expect(isPublicIp(a)).toBe(false);
    for (const a of ["203.0.113.7", "172.32.0.1", "8.8.8.8", "2001:db8::1", "2606:4700::1"]) expect(isPublicIp(a)).toBe(true);
  });
});

describe("resolveClientAddress (auto)", () => {
  it("direct exposure: the peer, never a header the client wrote", () => {
    expect(resolveClientAddress(req("198.51.100.20", { "x-forwarded-for": "1.2.3.4" }))).toEqual({ address: "198.51.100.20", internal: false, via: "socket" });
  });
  it("behind a load balancer in your network (ALB, nginx, k8s, Heroku): the entry it appended", () => {
    const r = resolveClientAddress(req("10.0.3.9", { "x-forwarded-for": "6.6.6.6, 203.0.113.7" }));
    expect(r).toEqual({ address: "203.0.113.7", internal: false, via: "forwarded" });
  });
  it("several private hops: still the first public address from the right", () => {
    expect(resolveClientAddress(req("::ffff:10.0.0.2", { "x-forwarded-for": "203.0.113.7, 10.0.0.9, 192.168.0.4" })).address).toBe("203.0.113.7");
  });
  it("only private addresses: internal (your own SSR or health checks)", () => {
    expect(resolveClientAddress(req("10.0.0.2", { "x-forwarded-for": "10.0.0.7" }))).toEqual({ address: "10.0.0.2", internal: true, via: "socket" });
    expect(resolveClientAddress(req("127.0.0.1")).internal).toBe(true);
  });
  it("Cloudflare in front: cf-connecting-ip, only when the peer is Cloudflare", () => {
    expect(resolveClientAddress(req("172.68.1.1", { "cf-connecting-ip": "203.0.113.7", "x-forwarded-for": "6.6.6.6, 203.0.113.7" })).address).toBe("203.0.113.7");
    expect(resolveClientAddress(req("198.51.100.20", { "cf-connecting-ip": "6.6.6.6" })).address).toBe("198.51.100.20");
  });
  it("hosts known from the environment use their own header", () => {
    expect(resolveClientAddress(req("66.241.1.1", { "fly-client-ip": "203.0.113.7", "x-forwarded-for": "203.0.113.7, 66.241.1.1" }), "auto", "fly").via).toBe("platform:fly");
    expect(resolveClientAddress(req("10.1.1.1", { "x-vercel-forwarded-for": "203.0.113.7" }), "auto", "vercel").address).toBe("203.0.113.7");
    expect(resolveClientAddress(req("100.64.0.3", { "x-real-ip": "203.0.113.7" }), "auto", "railway").address).toBe("203.0.113.7");
  });
  it("an address the framework resolved (Express trust proxy) wins", () => {
    expect(resolveClientAddress(req("10.0.0.2", { "x-forwarded-for": "203.0.113.7" }, "::ffff:203.0.113.8"))).toEqual({ address: "203.0.113.8", internal: false, via: "framework" });
  });
  it("looks at no more than 32 entries", () => {
    const xff = Array.from({ length: 40 }, () => "10.0.0.1").join(", ");
    expect(resolveClientAddress(req("10.0.0.2", { "x-forwarded-for": `203.0.113.7, ${xff}` })).internal).toBe(true);
  });
});

describe("resolveClientAddress (explicit modes)", () => {
  it("socket, header, hops, proxies", () => {
    const h = { "x-forwarded-for": "6.6.6.6, 203.0.113.7, 130.211.0.5", "cloudfront-viewer-address": "198.51.100.10:46532" };
    expect(resolveClientAddress(req("35.191.0.1", h), "socket").address).toBe("35.191.0.1");
    expect(resolveClientAddress(req("10.0.0.2", h), { header: "CloudFront-Viewer-Address" }).address).toBe("198.51.100.10");
    expect(resolveClientAddress(req("35.191.0.1", h), { hops: 2 }).address).toBe("203.0.113.7"); // GCP: LB address last
    expect(resolveClientAddress(req("35.191.0.1", h), { proxies: ["35.191.0.0/16", "130.211.0.0/22"] }).address).toBe("203.0.113.7");
    expect(resolveClientAddress(req("10.0.0.2", {}), { header: "x-real-ip" })).toEqual({ address: "10.0.0.2", internal: true, via: "socket" });
  });
  it("validates modes", () => {
    expect(clientIpModeProblem("auto")).toBeNull();
    expect(clientIpModeProblem({ hops: 0 })).toMatch(/hops/);
    expect(clientIpModeProblem({ proxies: ["10.0.0.0/33"] })).toMatch(/not an address/);
    expect(clientIpModeProblem({ header: "x-real-ip", hops: 1 })).toMatch(/exactly one/);
    expect(clientIpModeProblem("first")).toMatch(/must be/);
  });
});

describe("detectPlatform", () => {
  it("reads the variables each host sets", () => {
    expect(detectPlatform({ FLY_APP_NAME: "x" })).toBe("fly");
    expect(detectPlatform({ VERCEL: "1" })).toBe("vercel");
    expect(detectPlatform({ RAILWAY_PROJECT_ID: "p" })).toBe("railway");
    expect(detectPlatform({ GAE_APPLICATION: "a" })).toBe("appengine");
    expect(detectPlatform({})).toBeNull();
  });
});
