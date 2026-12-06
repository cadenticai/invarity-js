// The debugger trap runs on Chromium pages reachable from the internet only (packages/sdk/src/probes/trap.ts).
import { describe, expect, it } from "vitest";
import { isPublicHost, trapAllowed } from "../src/probes/trap.js";

// Node 20 has no navigator (browsers always do); the gate reads it for defaults.
if (typeof navigator === "undefined") Object.defineProperty(globalThis, "navigator", { value: { userAgent: "" }, configurable: true });

const CHROME = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
const FIREFOX = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:142.0) Gecko/20100101 Firefox/142.0";
const SAFARI = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15";

describe("public hosts", () => {
  it("are names and addresses the internet reaches", () => {
    for (const h of ["shop.example", "www.example.co.uk", "8.8.8.8", "[2001:db8::1]", "app.vercel.app"]) expect(isPublicHost(h), h).toBe(true);
  });
  it("aren't where developers run their apps", () => {
    for (const h of ["localhost", "app.localhost", "printer.local", "shop.test", "api.internal", "nas.home.arpa", "router.lan", "intranet", "127.0.0.1", "10.0.0.5", "172.20.1.1", "192.168.1.10", "169.254.1.1", "100.64.0.1", "0.0.0.0", "[::1]", "[fd00::1]", "[fe80::1]", ""]) {
      expect(isPublicHost(h), h).toBe(false);
    }
  });
});

describe("where the trap runs", () => {
  it("Chromium on public hosts; anywhere in the lab", () => {
    expect(trapAllowed("public", CHROME, "shop.example")).toBe(true);
    expect(trapAllowed("public", CHROME, "localhost")).toBe(false);
    expect(trapAllowed("all", CHROME, "localhost")).toBe(true);
  });
  it("not on phones (no wake-ups there)", () => {
    const android = "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36";
    expect(trapAllowed("all", android, "shop.example", undefined)).toBe(false);
    expect(trapAllowed("all", CHROME, "shop.example", { mobile: true })).toBe(false);
    expect(trapAllowed("all", CHROME, "shop.example", { mobile: false })).toBe(true);
  });
  it("never in Firefox or Safari, whose devtools don't ignore-list it", () => {
    expect(trapAllowed("all", FIREFOX, "shop.example")).toBe(false);
    expect(trapAllowed("all", SAFARI, "shop.example")).toBe(false);
  });
});
