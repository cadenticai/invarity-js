import { afterEach, describe, expect, it } from "vitest";
import { DEFAULT_NOTICE, noticeMode, noticeText, showNotice } from "../src/notice.js";

function fakeDoc(withBody = true) {
  const placed: Array<{ attrs: Record<string, string>; style: Record<string, string>; textContent: string | null }> = [];
  const listeners: Array<() => void> = [];
  const doc = {
    body: withBody ? { prepend: (n: unknown) => void placed.push(n as never) } : null,
    createElement: () => {
      const attrs: Record<string, string> = {};
      return { attrs, setAttribute: (k: string, v: string) => void (attrs[k] = v), style: {} as Record<string, string>, textContent: null as string | null };
    },
    addEventListener: (_t: string, fn: () => void) => void listeners.push(fn),
  };
  return { doc, placed, listeners };
}
const reset = () => delete (globalThis as unknown as Record<symbol, boolean>)[Symbol.for("reguard.notice")];

describe("the notice to automated agents", () => {
  afterEach(reset);

  it("reads only the two modes, and falls back to the default text", () => {
    expect([noticeMode("all"), noticeMode("flagged"), noticeMode("on"), noticeMode(undefined)]).toEqual(["all", "flagged", undefined, undefined]);
    expect(noticeText(undefined)).toBe(DEFAULT_NOTICE);
    expect(noticeText("  Our   terms forbid copying.  ")).toBe("Our terms forbid copying.");
    expect(noticeText("x".repeat(900))).toHaveLength(600);
    expect(DEFAULT_NOTICE).not.toMatch(/crime/i); // it claims nothing a site's terms can't back
  });

  it("all: first in the body, visually hidden and hidden from screen readers, logged once", () => {
    const { doc, placed } = fakeDoc();
    const logged: string[] = [];
    expect(showNotice("Notice text", "all", doc as never, (t) => logged.push(t))).toBe(true);
    expect(showNotice("Notice text", "all", doc as never, (t) => logged.push(t))).toBe(false); // once per page
    expect(placed).toHaveLength(1);
    expect(placed[0]!.attrs).toEqual({ "data-reguard-notice": "all", "aria-hidden": "true" });
    expect(placed[0]!.style).toMatchObject({ position: "absolute", width: "1px", height: "1px", overflow: "hidden" });
    expect(placed[0]!.textContent).toBe("Notice text");
    expect(logged).toEqual(["Notice text"]);
  });

  it("flagged: readable by assistive technology (only flagged visits get it); waits for the body", () => {
    const { doc, placed, listeners } = fakeDoc(false);
    showNotice("Notice text", "flagged", doc as never, () => {});
    expect(placed).toHaveLength(0);
    (doc as { body: unknown }).body = { prepend: (n: unknown) => void placed.push(n as never) };
    listeners.forEach((fn) => fn());
    expect(placed[0]!.attrs).toEqual({ "data-reguard-notice": "flagged", role: "note" });
  });
});
