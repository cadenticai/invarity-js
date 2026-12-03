import { describe, expect, it } from "vitest";
import { positive, Recorder } from "../src/recorder.js";

describe("quiet-mode news", () => {
  it("only positive values of watched ids are news", () => {
    const rec = new Recorder();
    let calls = 0;
    rec.onNews = () => calls++;
    rec.watch(["b.webdriver", "b.eval_stack", "b.non_native_functions"]);
    rec.set("b.webdriver", false);
    rec.set("b.non_native_functions", []);
    rec.set("c.ua", "Mozilla/5.0");
    rec.event("g.click", { dt: 120 });
    expect(rec.news).toBe(false);
    rec.event("b.eval_stack", { api: "fetch" });
    expect(rec.news).toBe(true);
    expect(calls).toBe(1);
    rec.snapshot();
    expect(rec.news).toBe(false);
    rec.set("b.webdriver", true);
    expect(rec.news).toBe(true);
  });

  it("signals recorded before watch() count once watched", () => {
    const rec = new Recorder();
    rec.set("b.webdriver", true);
    rec.watch(["b.webdriver"]);
    expect(rec.news).toBe(true);
  });

  it("positive", () => {
    expect([true, 1, "x", ["a"], {}].map(positive)).toEqual([true, true, true, true, true]);
    expect([false, 0, "", [], null, undefined].map(positive)).toEqual([false, false, false, false, false, false]);
  });
});
