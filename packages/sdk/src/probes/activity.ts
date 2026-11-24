/**
 * Family E — side effects of capture (DOM snapshots, accessibility trees, screenshots,
 * debugging banners) and Family G — behavior telemetry. Behavior records timings, counts and
 * trust flags only: never key values, field contents or text.
 */
import type { Recorder } from "../recorder.js";
import { round } from "../recorder.js";
import { safe } from "../util.js";

export function startCaptureProbes(rec: Recorder, tarpitNodes: number): void {
  safe(() => heartbeat(rec));
  safe(() => observeLongFrames(rec));
  safe(() => watchResizes(rec));
  safe(() => watchScreenshotStyles(rec));
  if (tarpitNodes > 0) safe(() => buildTarpit(tarpitNodes));
}

// Main-thread stalls with no page script running: inspector work (snapshot serialization,
// AX tree, debugger pauses) blocks the renderer main thread.
function heartbeat(rec: Recorder): void {
  const period = 50;
  let last = performance.now();
  const beat = () => {
    const now = performance.now();
    const lag = now - last - period;
    if (!document.hidden && lag > 100) rec.event("e.stall", { ms: Math.round(lag) });
    last = now;
    setTimeout(beat, period);
  };
  setTimeout(beat, period);
  document.addEventListener("visibilitychange", () => {
    last = performance.now();
  });
}

function observeLongFrames(rec: Recorder): void {
  const supported = (PerformanceObserver as { supportedEntryTypes?: readonly string[] }).supportedEntryTypes ?? [];
  if (!supported.includes("long-animation-frame")) {
    rec.set("e.loaf_supported", false);
    return;
  }
  rec.set("e.loaf_supported", true);
  new PerformanceObserver((list) => {
    for (const entry of list.getEntries() as unknown as Array<{
      duration: number;
      blockingDuration?: number;
      scripts?: unknown[];
      styleAndLayoutStart?: number;
      renderStart?: number;
      startTime: number;
    }>) {
      if (entry.duration < 100) continue;
      rec.event("e.loaf", {
        dur: Math.round(entry.duration),
        block: Math.round(entry.blockingDuration ?? 0),
        scripts: entry.scripts?.length ?? 0,
        layout: entry.styleAndLayoutStart ? Math.round(entry.styleAndLayoutStart - entry.startTime) : null,
      });
    }
  }).observe({ type: "long-animation-frame", buffered: true });
}

// Full-page screenshots resize the viewport to the document height and back; extension
// debugging banners shrink innerHeight while outerHeight stays the same.
function watchResizes(rec: Recorder): void {
  let last = { iw: innerWidth, ih: innerHeight, ow: outerWidth, oh: outerHeight };
  window.addEventListener(
    "resize",
    () => {
      const cur = { iw: innerWidth, ih: innerHeight, ow: outerWidth, oh: outerHeight };
      rec.event("e.resize", {
        ...cur,
        sh: document.documentElement.scrollHeight,
        innerOnly: cur.oh === last.oh && cur.ow === last.ow && (cur.ih !== last.ih || cur.iw !== last.iw),
      });
      last = cur;
    },
    { passive: true },
  );
}

// Playwright screenshots set `caret-color: transparent !important` on inputs and finish/cancel
// running animations, then restore both.
function watchScreenshotStyles(rec: Recorder): void {
  const mo = new MutationObserver((records) => {
    for (const r of records) {
      const el = r.target as HTMLElement;
      if (r.attributeName === "style" && el.style?.getPropertyValue("caret-color") === "transparent") {
        rec.event("e.caret_transparent", { tag: el.tagName });
        return;
      }
    }
  });
  mo.observe(document.documentElement, { attributes: true, attributeFilter: ["style"], subtree: true });
  let cancels = 0;
  document.addEventListener("animationcancel", () => {
    cancels++;
    rec.set("e.animation_cancels", cancels);
  }, { capture: true, passive: true });
}

// Free for rendering (display:none subtrees are not styled or laid out), but every node must be
// serialized by DOMSnapshot.captureSnapshot and walked by DOM-extraction agents.
function buildTarpit(n: number): void {
  const root = document.createElement("div");
  root.style.display = "none";
  root.setAttribute("aria-hidden", "true");
  const frag = document.createDocumentFragment();
  for (let i = 0; i < n; i++) {
    const d = document.createElement(i % 3 === 0 ? "span" : "div");
    d.setAttribute("data-k", String(i));
    if (i % 7 === 0) d.textContent = "·";
    frag.appendChild(d);
  }
  root.appendChild(frag);
  (document.body ?? document.documentElement).appendChild(root);
}

// ---------------------------------------------------------------------------------------------
// G: behavior telemetry.
// ---------------------------------------------------------------------------------------------

export function startBehaviorTelemetry(rec: Recorder): void {
  const counts: Record<string, number> = {};
  const bump = (k: string) => {
    counts[k] = (counts[k] ?? 0) + 1;
  };
  rec.setLazy("g.counts", () => ({ ...counts }));
  let lastMoveT = -1;
  let movesSinceClick = 0;
  let lastKeyT = -1;
  let composing = false;
  let lastPasteT = -1;
  let firstInteraction: number | null = null;
  rec.setLazy("g.first_interaction_ms", () => firstInteraction);
  const mark = () => {
    if (firstInteraction === null) firstInteraction = Math.round(performance.now());
  };

  const on = (type: string, fn: (e: Event) => void) =>
    window.addEventListener(type, (e) => safe(() => fn(e)), { capture: true, passive: true });

  on("pointermove", (e) => {
    bump(e.isTrusted ? "move" : "move_untrusted");
    lastMoveT = performance.now();
    movesSinceClick++;
  });
  on("click", (e) => {
    const me = e as MouseEvent;
    mark();
    bump(e.isTrusted ? "click" : "click_untrusted");
    const target = me.target as Element | null;
    const r = target?.getBoundingClientRect?.();
    const data: Record<string, unknown> = {
      trusted: e.isTrusted,
      moves: movesSinceClick,
      sinceMove: lastMoveT < 0 ? null : Math.round(performance.now() - lastMoveT),
    };
    if (r && r.width > 0 && r.height > 0) {
      // Offset from the element centre, normalized to its size (0,0 = exact centre).
      data.dx = round((me.clientX - (r.left + r.width / 2)) / r.width, 3);
      data.dy = round((me.clientY - (r.top + r.height / 2)) / r.height, 3);
    }
    rec.event("g.click", data);
    movesSinceClick = 0;
  });
  on("keydown", (e) => {
    mark();
    bump(e.isTrusted ? "keydown" : "keydown_untrusted");
    lastKeyT = performance.now();
  });
  on("compositionstart", () => {
    composing = true;
  });
  on("compositionend", () => {
    composing = false;
  });
  on("paste", () => {
    lastPasteT = performance.now();
  });
  on("input", (e) => {
    const ie = e as InputEvent;
    bump(e.isTrusted ? "input" : "input_untrusted");
    if (ie.inputType !== "insertText" || composing) return;
    const now = performance.now();
    const keyed = lastKeyT >= 0 && now - lastKeyT < 150;
    const pasted = lastPasteT >= 0 && now - lastPasteT < 150;
    const target = ie.target as Element | null;
    let autofill = false;
    try {
      autofill = !!target?.matches?.(":autofill");
    } catch {
      /* selector unsupported */
    }
    if (!keyed && !pasted && !autofill) {
      rec.event("g.insert_without_key", {
        trusted: e.isTrusted,
        len: typeof ie.data === "string" ? Math.min(ie.data.length, 999) : null,
      });
    }
  });
  on("change", (e) => {
    if (!e.isTrusted) rec.event("g.untrusted_change", { tag: (e.target as Element | null)?.tagName ?? "" });
  });
  on("scroll", () => bump("scroll"));
  document.addEventListener("visibilitychange", () => bump(document.hidden ? "hidden" : "visible"));
}
