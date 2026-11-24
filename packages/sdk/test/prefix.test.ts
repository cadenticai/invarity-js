import { describe, expect, it } from "vitest";
import { isCrossOrigin, prefixFromScript } from "../src/prefix.js";

const PAGE = "https://shop.example/products/42?ref=x";

describe("prefixFromScript", () => {
  it("talks first-party when the script is served from the page's own origin", () => {
    expect(prefixFromScript("https://shop.example/_s/sdk.js", PAGE)).toBe("/_s");
    expect(prefixFromScript("/_s/sdk.js", PAGE)).toBe("/_s");
    expect(prefixFromScript("https://shop.example/_s/sdk/0.4.0.js", PAGE)).toBe("/_s");
  });

  it("talks to Reguard cross-origin when the script came from Reguard", () => {
    expect(prefixFromScript("https://api.reguard.site/_s/sdk.js", PAGE)).toBe("https://api.reguard.site/_s");
    expect(prefixFromScript("https://api.reguard.site/_s/sdk/0.4.0.js", PAGE)).toBe("https://api.reguard.site/_s");
    expect(prefixFromScript("http://127.0.0.1:4000/_s/sdk.js", "http://127.0.0.1:3000/")).toBe("http://127.0.0.1:4000/_s");
  });

  it("lets data-prefix decide, path or URL", () => {
    expect(prefixFromScript("https://api.reguard.site/_s/sdk.js", PAGE, "/collector/")).toBe("/collector");
    expect(prefixFromScript("/_s/sdk.js", PAGE, "https://c.example/_s/")).toBe("https://c.example/_s");
    expect(prefixFromScript("/_s/sdk.js", PAGE, "https://shop.example/_s")).toBe("/_s");
  });

  it("falls back to /_s for a self-hosted build or no script element", () => {
    expect(prefixFromScript("https://cdn.example/re-detect.js", PAGE)).toBe("/_s");
    expect(prefixFromScript("/static/re-detect.js", PAGE)).toBe("/_s");
    expect(prefixFromScript(undefined, PAGE)).toBe("/_s");
    expect(prefixFromScript("", PAGE)).toBe("/_s");
  });
});

describe("isCrossOrigin", () => {
  it("compares the prefix's origin with the page's", () => {
    expect(isCrossOrigin("/_s", "https://shop.example")).toBe(false);
    expect(isCrossOrigin("https://shop.example/_s", "https://shop.example")).toBe(false);
    expect(isCrossOrigin("https://api.reguard.site/_s", "https://shop.example")).toBe(true);
    expect(isCrossOrigin("http://shop.example/_s", "https://shop.example")).toBe(true);
  });
});
