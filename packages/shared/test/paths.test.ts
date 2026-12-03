import { describe, expect, it } from "vitest";
import { canonicalPath, isSourceMapPath, matchesBoth, matchesEither } from "../src/paths.js";
import { skipMatcher } from "../src/collect.js";

describe("canonicalPath", () => {
  it("decodes once, collapses slashes, resolves dot segments", () => {
    expect(canonicalPath("/%61pi/items?x=1")).toEqual({ raw: "/%61pi/items", decoded: "/api/items" });
    expect(canonicalPath("/app.js%2Emap")).toEqual({ raw: "/app.js%2Emap", decoded: "/app.js.map" });
    expect(canonicalPath("//api///items")).toEqual({ raw: "//api///items", decoded: "/api/items" });
    expect(canonicalPath("/public/../api/x").decoded).toBe("/api/x");
    expect(canonicalPath("/a/./b/").decoded).toBe("/a/b/");
    expect(canonicalPath("/../../etc").decoded).toBe("/etc");
    expect(canonicalPath("/a/b/..").decoded).toBe("/a/");
    expect(canonicalPath("/%252e%252e/x").decoded).toBe("/%2e%2e/x"); // once, not twice
    expect(canonicalPath("/api%2Fitems").decoded).toBe("/api/items");
  });
  it("cuts absolute-form targets to their path", () => {
    expect(canonicalPath("http://shop.example/api/items?q=1")).toEqual({ raw: "/api/items", decoded: "/api/items" });
    expect(canonicalPath("https://shop.example")).toEqual({ raw: "/", decoded: "/" });
  });
  it("keeps escapes that aren't UTF-8 (decoding only ASCII ones)", () => {
    expect(canonicalPath("/%61/%ff").decoded).toBe("/a/%ff");
    expect(canonicalPath("/%zz/%61").decoded).toBe("/%zz/a");
    expect(canonicalPath("/caf%C3%A9").decoded).toBe("/café");
  });
  it("adds a leading slash and survives empty input", () => {
    expect(canonicalPath("")).toEqual({ raw: "/", decoded: "/" });
    expect(canonicalPath("api")).toEqual({ raw: "/api", decoded: "/api" });
  });
});

describe("matching", () => {
  const api = skipMatcher(["/api/*"]);
  it("protections match either form; exemptions need both", () => {
    expect(matchesEither(api, canonicalPath("/%61pi/items"))).toBe(true);
    expect(matchesBoth(skipMatcher(["/webhooks/*"]), canonicalPath("/webhooks/../api/x"))).toBe(false);
    expect(matchesBoth(skipMatcher(["/webhooks/*"]), canonicalPath("/webhooks/stripe"))).toBe(true);
  });
  it("source maps in either form", () => {
    expect(isSourceMapPath(canonicalPath("/x.js%2Emap"))).toBe(true);
    expect(isSourceMapPath(canonicalPath("/x.js.MAP?v=1"))).toBe(true);
    expect(isSourceMapPath(canonicalPath("/map"))).toBe(false);
  });
});
