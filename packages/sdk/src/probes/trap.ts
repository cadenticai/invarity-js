/**
 * A3 Debugger trap (SDK 0.9.5). A `debugger` statement ticked from a worker, loaded from a script
 * served under /node_modules/ (src/trap.ts): Chrome DevTools ignore-lists it by default and runs
 * through, coverage tools skip pauses, and a client that turns the Debugger on without either (REA's
 * passive tools) freezes the page until it detaches. Each pause is classified once it ends:
 *
 * - cued: DevTools was opening or closing around it (the viewport changed without the window, focus
 *   moved, a right-click for Inspect);
 * - resumed: a debugger stayed attached afterwards without stopping us (compiling stayed slow), or kept
 *   stopping us as a person pressing resume does: a person at a debugger. The trap stops for the page;
 * - released: the debugger let go without resuming, the attach-and-leave of an inspection tool.
 *   Pauses that follow at once (a tool attaching again) are one chain, classified together.
 * Only stops of at least TOOL_PAUSE_MS count as a tool's. DevTools also announces itself to the
 * collector (it downloads the page's source maps), which the claim excludes on its own.
 *
 * DevTools opening also holds the trap for a few seconds (it attaches only after its panel or window
 * appears), which closes the moment between DevTools turning the Debugger on and sending its ignore
 * list. Chromium on public hosts only: the DevTools protocol is Chromium's, Firefox and Safari don't
 * ignore-list by default, and localhost is where developers attach IDE debuggers.
 */
import type { Recorder } from "../recorder.js";
import { round } from "../recorder.js";
import { every, idle, safe } from "../util.js";

/** A synchronous statement that took this long stopped in a debugger. */
const PAUSE_MS = 50;
/**
 * Only a stop this long can count as a tool's: a browser hiccup (a long garbage collection landing on
 * the statement) almost never lasts this long, while a tool's attach lasts its whole observation.
 */
const TOOL_PAUSE_MS = 150;
/** A debugger that stops the page this many times in a row is a person pressing resume: stop for the page. */
const CHAIN_MAX = 4;
/** DevTools attaches within a second or two of its panel or window appearing. */
const HOLD_MS = 3000;
/** How far from a pause a DevTools sign still counts as DevTools. */
const CUE_MS = 1000;

const KEY = Symbol.for("reguard.trap");
type TrapFn = () => number;

/**
 * Desktop Chromium (inspection tools attach to desktop Chrome; phones are spared the ticks), on a host
 * reachable from the internet (unless `scope` is "all").
 */
export function trapAllowed(scope: "public" | "all" | undefined, ua = navigator.userAgent, host = location.hostname, uaData = (navigator as unknown as { userAgentData?: { mobile?: boolean } }).userAgentData): boolean {
  const chromium = Boolean(uaData) || /\bChrome\/\d/.test(ua);
  if (!chromium || uaData?.mobile === true || /\bMobile\b/.test(ua)) return false;
  return scope === "all" || isPublicHost(host);
}

/** False for localhost, private and link-local addresses, single-label names and .local/.test/.internal hosts. */
export function isPublicHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!h || h === "localhost") return false;
  if (/\.(?:localhost|local|test|internal|home\.arpa|lan)$/.test(h)) return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) {
    const [a, b] = h.split(".").map(Number) as [number, number];
    return !(a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168));
  }
  if (h.includes(":")) return !(h === "::1" || /^f[cd]/.test(h) || /^fe[89ab]/.test(h));
  return h.includes(".");
}

/** Loads the trap script (once per page; the browser caches it across pages). */
function loadTrap(src: string, nonce: string | undefined): Promise<TrapFn | undefined> {
  return new Promise((resolve) => {
    const have = (self as unknown as Record<symbol, unknown>)[KEY];
    if (typeof have === "function") return resolve(have as TrapFn);
    const s = document.createElement("script");
    s.async = true;
    s.src = src;
    if (nonce) s.nonce = nonce;
    s.onload = () => {
      const f = (self as unknown as Record<symbol, unknown>)[KEY];
      resolve(typeof f === "function" ? (f as TrapFn) : undefined);
    };
    s.onerror = () => resolve(undefined);
    (document.head ?? document.documentElement).appendChild(s);
  });
}

/**
 * Compile cost of a fresh 64 KB function, relative to this page's own baseline: several times higher
 * while any debugger is attached (it records every new script). Measured only after a pause, so a
 * clean page pays three small compiles at idle and nothing more. Undefined where eval is blocked (CSP).
 */
function compileGauge(): { ratio(): number | undefined } | undefined {
  let pad = "";
  let n = 0;
  const once = (): number => {
    const t0 = performance.now();
    // biome-ignore lint/security/noGlobalEval: a timing probe; the source is a comment and a number
    new Function(`${pad}return ${n++};`);
    return performance.now() - t0;
  };
  try {
    pad = `/*${"y".repeat(65536)}*/`;
    once();
  } catch {
    return undefined;
  }
  let base: number | undefined;
  idle(() => {
    try {
      const xs = [once(), once(), once()].sort((a, b) => a - b);
      base = Math.max(xs[1]!, 0.05);
    } catch {
      /* eval blocked after all */
    }
  });
  return {
    ratio: () => {
      if (base === undefined) return undefined;
      try {
        return Math.min(once(), once()) / base;
      } catch {
        return undefined;
      }
    },
  };
}

export function startTrap(rec: Recorder, src: string, intervalMs: number, nonce?: string): void {
  void loadTrap(src, nonce).then((trap) => {
    if (!trap) {
      rec.set("a3.unavailable", true);
      return;
    }
    safe(() => run(rec, trap, intervalMs));
  });
}

function run(rec: Recorder, trap: TrapFn, intervalMs: number): void {
  let samples = 0;
  let stopped = false;
  let pending = false;
  let holdUntil = 0;
  let lastCue = -Infinity;
  rec.setLazy("a3.samples", () => samples);
  rec.set("a3.interval_ms", intervalMs);
  const cue = (hold: boolean) => {
    lastCue = performance.now();
    if (hold) holdUntil = lastCue + HOLD_MS;
  };
  let size = [innerWidth, innerHeight, outerWidth, outerHeight];
  addEventListener(
    "resize",
    () => {
      const now = [innerWidth, innerHeight, outerWidth, outerHeight];
      // The viewport changed but the window didn't: a docked DevTools (or a debugging banner).
      if (now[2] === size[2] && now[3] === size[3]) cue(true);
      size = now;
    },
    { passive: true },
  );
  addEventListener("blur", () => cue(true));
  addEventListener("focus", () => cue(false));
  addEventListener("contextmenu", () => cue(true), { passive: true });
  const gauge = compileGauge();

  const measure = (): number => {
    const gap = trap();
    samples++;
    // Only gaps a rule could care about: a value is news to a quiet page, and a clean tick rounds to 0 or 1 ms.
    if (gap >= 5) rec.max("a3.main.maxGapMs", Math.round(gap));
    if (gap >= 20) rec.event("a3.gap", { where: "main", ms: Math.round(gap) });
    return gap;
  };
  const tick = () => {
    if (stopped || pending || performance.now() < holdUntil) return;
    const gap = measure();
    if (gap < PAUSE_MS) return;
    pending = true;
    // A pause, then as many as follow at once (a tool that attaches again straight away), until a tick
    // runs freely; a debugger that keeps stopping us is a person pressing resume.
    const chain = [{ ms: gap, start: performance.now() - gap }];
    const recheck = () => {
      const g = measure();
      if (g >= PAUSE_MS) {
        chain.push({ ms: g, start: performance.now() - g });
        if (chain.length < CHAIN_MAX) return void setTimeout(recheck, 50);
        return finish(true);
      }
      finish(false);
    };
    // Did the debugger leave, or stay without stopping us (DevTools once its ignore list arrives, a
    // person who deactivated breakpoints)? Compile cost says, where eval is allowed.
    const finish = (looping: boolean) => {
      const ratio = looping ? undefined : gauge?.ratio();
      // 4x: a busy machine can push a clean page to ~3x; a debugger that's still there reads 3-16x
      // (DevTools, at the low end, also announces itself by downloading the source map).
      const stayed = looping || (ratio !== undefined && ratio >= 4);
      setTimeout(() => {
        pending = false;
        if (stayed) {
          stopped = true;
          rec.inc("a3.resumed");
        }
        for (const p of chain) {
          rec.inc("a3.main.gaps50");
          const cued = lastCue >= p.start - CUE_MS;
          if (cued) rec.inc("a3.cued");
          else if (p.ms >= TOOL_PAUSE_MS) {
            rec.inc("a3.tool_pause");
            if (!stayed) rec.inc("a3.released");
          }
          rec.event("a3.pause", { ms: Math.round(p.ms), released: !stayed, resumed: stayed, cued, ...(ratio !== undefined ? { e2: round(ratio) } : {}) });
        }
      }, CUE_MS);
    };
    setTimeout(recheck, 50);
  };

  // Hidden or occluded pages get main-thread timers throttled to ~1 Hz; a worker's messages aren't.
  const ticker = workerTicker(Math.max(100, intervalMs), () => safe(tick));
  rec.set("a3.driver", ticker ? "worker" : "timer");
  if (!ticker) every(intervalMs, tick);
}

function workerTicker(ms: number, onTick: () => void): boolean {
  try {
    const w = new Worker(URL.createObjectURL(new Blob([`setInterval(() => postMessage(0), ${ms});`], { type: "text/javascript" })));
    w.onmessage = onTick;
    return true;
  } catch {
    return false;
  }
}
