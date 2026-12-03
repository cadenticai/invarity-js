import { describe, expect, it } from "vitest";
import { callOrigin, frameLocation, sameOriginTarget } from "../src/provenance.js";

const sdk = [
  "Error",
  "    at sampledStack (https://shop.example.com/_s/sdk.js:1:2001)",
  "    at inspect (https://shop.example.com/_s/sdk.js:1:2300)",
  "    at Object.apply (https://shop.example.com/_s/sdk.js:1:2500)",
];
const stack = (...outer: string[]) => [...sdk, ...outer].join("\n");

describe("call provenance", () => {
  it("page scripts, inline scripts, async continuations and blobs are the page", () => {
    expect(callOrigin(stack("    at loadInvoices (https://shop.example.com/static/app.js:1:4410)", "    at HTMLButtonElement.<anonymous> (https://shop.example.com/static/app.js:1:900)"))).toBe("page");
    expect(callOrigin(stack("    at https://shop.example.com/account:12:30"))).toBe("page");
    expect(callOrigin(stack("    at dispatchXhrRequest (https://cdn.example.net/axios.min.js:2:8000)", "    at new Promise (<anonymous>)", "    at async Axios.request (https://cdn.example.net/axios.min.js:2:9100)"))).toBe("page");
    expect(callOrigin(stack("    at onmessage (blob:https://shop.example.com/3b1f-77aa:4:2)"))).toBe("page");
  });

  it("eval and new Function belong to whoever called them", () => {
    expect(callOrigin(stack("    at eval (eval at compile (https://shop.example.com/static/vendor.js:3:120), <anonymous>:1:15)"))).toBe("page");
    expect(callOrigin(stack("    at eval (eval at f (eval at g (https://shop.example.com/static/vendor.js:3:120)), <anonymous>:1:15)"))).toBe("page");
    // Playwright's evaluate: UtilityScript evaluates through the page's eval, from no URL.
    expect(callOrigin(stack("    at eval (eval at evaluate (:313:29), <anonymous>:1:13)", "    at UtilityScript.evaluate (<anonymous>:320:18)", "    at UtilityScript.<anonymous> (<anonymous>:1:44)"))).toBe("injected");
  });

  it("CDP evaluate from any tool and the console are injected", () => {
    expect(callOrigin(stack("    at <anonymous>:3:15"))).toBe("injected");
    expect(callOrigin(stack("    at grab (<anonymous>:2:9)", "    at <anonymous>:7:1"))).toBe("injected");
    expect(callOrigin(stack("    at __puppeteer_evaluation_script__:3:15"))).toBe("injected");
    expect(callOrigin(stack("    at pptr:evaluate;mcp%3Aevaluate_script:2:20"))).toBe("injected");
    // An injected function calling the page's own code still started outside it.
    expect(callOrigin(stack("    at loadInvoices (https://shop.example.com/static/app.js:1:4410)", "    at <anonymous>:1:1"))).toBe("injected");
    // After an await inside the evaluated function, the resumed frame still has no URL.
    expect(callOrigin(stack("    at async <anonymous>:4:22"))).toBe("injected");
  });

  it("extensions are their own kind; native frames never decide", () => {
    expect(callOrigin(stack("    at chrome-extension://abcdefghijklmnop/content.js:10:5"))).toBe("extension");
    expect(callOrigin(stack("    at https://shop.example.com/static/app.js:1:1", "    at Array.forEach (<anonymous>)"))).toBe("page");
    expect(callOrigin(sdk.join("\n"))).toBe("page");
    expect(callOrigin("")).toBe("page");
  });

  it("frame locations", () => {
    expect(frameLocation("    at f (https://a.example/x.js:1:2)")).toBe("https://a.example/x.js");
    expect(frameLocation("    at new Promise (<anonymous>)")).toBeNull();
    expect(frameLocation("    at <anonymous>:1:1")).toBe("<anonymous>");
    expect(frameLocation("Error")).toBeNull();
  });

  it("same-origin targets", () => {
    const base = "https://shop.example.com/invoices";
    expect(sameOriginTarget("/api/customers", base)).toBe(true);
    expect(sameOriginTarget("https://shop.example.com/api/x", base)).toBe(true);
    expect(sameOriginTarget(new URL("https://api.stripe.com/v1"), base)).toBe(false);
    expect(sameOriginTarget({ url: "/api/y" }, base)).toBe(true);
    expect(sameOriginTarget(undefined, base)).toBe(false);
  });
});
