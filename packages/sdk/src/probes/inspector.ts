/**
 * Family A — "an inspector is attached". Mechanism-level probes: they observe side effects of
 * CDP domains (Runtime, Debugger, Profiler, Target auto-attach) rather than any one tool.
 */
import type { Recorder } from "../recorder.js";
import { round } from "../recorder.js";
import { every, safe } from "../util.js";

// ---------------------------------------------------------------------------------------------
// A1 Runtime preview traps.
// With Runtime enabled, V8's inspector builds previews of console arguments. Objects logged
// while no client listens are buffered and previewed when a client later sends Runtime.enable,
// so armed traps also fire on *late* attach. Each variant is measured separately; only the ones
// that stay silent in clean runs become rules.
// ---------------------------------------------------------------------------------------------

const keepAlive: unknown[] = [];
const MAX_KEEP = 16;

function trapProxy(rec: Recorder, variant: string): object {
  const fire = (trap: string) => rec.event("a1.fire", { variant, trap });
  return new Proxy(
    {},
    {
      ownKeys(target) {
        fire("ownKeys");
        return Reflect.ownKeys(target);
      },
      getOwnPropertyDescriptor(target, key) {
        fire("getOwnPropertyDescriptor");
        return Reflect.getOwnPropertyDescriptor(target, key);
      },
      get(target, key, receiver) {
        // Recorded separately: property reads can come from non-inspector paths too.
        if (typeof key === "string") rec.event("a1.get", { variant, key });
        return Reflect.get(target, key, receiver);
      },
    },
  );
}

function keep(o: unknown): void {
  keepAlive.push(o);
  if (keepAlive.length > MAX_KEEP) keepAlive.shift();
}

export function armRuntimePreviewTraps(rec: Recorder): void {
  const consoleAny = console as unknown as Record<string, (...args: unknown[]) => void>;
  const variants: Array<[string, () => void]> = [
    [
      "proxy_proto_groupend",
      () => {
        const o = Object.create(trapProxy(rec, "proxy_proto_groupend"));
        keep(o);
        consoleAny.groupEnd?.(o);
      },
    ],
    [
      "proxy_proto_debug",
      () => {
        const o = Object.create(trapProxy(rec, "proxy_proto_debug"));
        keep(o);
        consoleAny.debug?.(o);
      },
    ],
    [
      "inherited_getter_debug",
      () => {
        const parent = {};
        Object.defineProperty(parent, "stack", {
          enumerable: true,
          configurable: true,
          get() {
            rec.event("a1.fire", { variant: "inherited_getter_debug", trap: "get:stack" });
            return "";
          },
        });
        const o = Object.create(parent);
        keep(o);
        consoleAny.debug?.(o);
      },
    ],
    [
      "error_own_stack_legacy",
      () => {
        const e = new Error("");
        Object.defineProperty(e, "stack", {
          configurable: false,
          get() {
            rec.event("a1.fire", { variant: "error_own_stack_legacy", trap: "get:stack" });
            return "";
          },
        });
        keep(e);
        consoleAny.debug?.(e);
      },
    ],
  ];
  const arm = () => {
    for (const [, run] of variants) safe(run);
    rec.inc("a1.armed");
  };
  arm();
  // Re-arm so a page that floods the console buffer cannot push our traps out of it.
  every(60_000, arm);
}

// ---------------------------------------------------------------------------------------------
// A3 Debugger trap. With the Debugger domain enabled and breakpoints active, `debugger;` pauses
// until the client resumes. REA's passive tools never resume, so the synchronous gap spans the
// whole observation window. Normal pages see microseconds; tab throttling cannot stretch a
// synchronous statement.
// ---------------------------------------------------------------------------------------------

export function startDebuggerTrap(rec: Recorder, mode: "main" | "worker" | "off", intervalMs = 200): void {
  if (mode === "off") return;
  let samples = 0;
  rec.setLazy("a3.samples", () => samples);
  rec.set("a3.interval_ms", intervalMs);
  if (mode === "main") {
    const trap = () => {
      const t0 = performance.now();
      // biome-ignore lint/suspicious/noDebugger: load-bearing probe
      debugger;
      const gap = performance.now() - t0;
      samples++;
      recordGap(rec, gap, "main");
    };
    // Hidden or occluded pages get main-thread timers throttled to ~1 Hz, which would miss short
    // attach windows. Messages from a worker are not throttled that way, so a worker ticks the trap.
    const ticker = startWorker(rec, `setInterval(() => postMessage(0), ${Math.max(20, intervalMs)});`, () => safe(trap));
    rec.set("a3.driver", ticker ? "worker" : "timer");
    if (!ticker) every(intervalMs, trap);
  }
  if (mode === "worker") startWorker(rec, WORKER_TRAP_SRC, (msg) => {
    if (typeof msg.gap === "number") recordGap(rec, msg.gap, "worker");
  });
}

function recordGap(rec: Recorder, gap: number, where: string): void {
  rec.max(`a3.${where}.maxGapMs`, Math.round(gap));
  if (gap >= 20) rec.event("a3.gap", { where, ms: Math.round(gap) });
  if (gap >= 50) rec.inc(`a3.${where}.gaps50`);
}

const WORKER_TRAP_SRC = `
const tick = () => {
  const t0 = performance.now();
  debugger;
  const gap = performance.now() - t0;
  if (gap >= 20) postMessage({ gap });
  setTimeout(tick, 200);
};
setTimeout(tick, 200);
`;

function startWorker(
  rec: Recorder,
  src: string,
  onMessage: (msg: Record<string, unknown>) => void,
): Worker | undefined {
  try {
    const url = URL.createObjectURL(new Blob([src], { type: "text/javascript" }));
    const w = new Worker(url);
    w.onmessage = (e) => safe(() => onMessage((e.data ?? {}) as Record<string, unknown>));
    w.onerror = () => rec.inc("a4.worker_error");
    return w;
  } catch {
    rec.set("a4.worker_blocked", true);
    return undefined;
  }
}

// ---------------------------------------------------------------------------------------------
// A4 Worker start latency. Target.setAutoAttach{waitForDebuggerOnStart:true} (Playwright,
// Puppeteer, DevTools) holds each new worker until the client sends runIfWaitingForDebugger.
// Model feature only: the added latency is a few ms and device-dependent.
// ---------------------------------------------------------------------------------------------

export function startWorkerLatencyProbe(rec: Recorder): void {
  const latencies: number[] = [];
  rec.setLazy("a4.latencies", () => latencies.slice(-20));
  let runs = 0;
  const once = () => {
    if (runs++ >= 12) return;
    const t0 = performance.now();
    const w = startWorker(rec, "postMessage({ ok: 1 });", () => {
      latencies.push(round(performance.now() - t0));
      w?.terminate();
    });
  };
  setTimeout(once, 500);
  every(5_000, once);
}

// ---------------------------------------------------------------------------------------------
// A5 JIT-ratio monitor. Precise coverage (Profiler.startPreciseCoverage, used by REA
// observe_web_execution, DevTools Coverage, Playwright/Puppeteer coverage) prevents optimized
// code from running. A JIT-sensitive loop slows sharply relative to a native builtin for the
// duration of the coverage window, then recovers.
// ---------------------------------------------------------------------------------------------

function hotLoop(n: number): number {
  let s = 0;
  for (let i = 0; i < n; i++) s = (s + ((i * i) ^ (i >>> 3))) | 0;
  return s;
}

const REF_JSON = JSON.stringify(Array.from({ length: 4000 }, (_, i) => ({ i, v: (i * 7919) % 104729 })));

function refOp(reps: number): number {
  let acc = 0;
  for (let r = 0; r < reps; r++) acc += (JSON.parse(REF_JSON) as unknown[]).length;
  return acc;
}

function timeIt(fn: () => number): number {
  const t0 = performance.now();
  sink ^= fn();
  return performance.now() - t0;
}
let sink = 0;

export function startJitRatioMonitor(rec: Recorder): void {
  let n = 200_000;
  let reps = 1;
  const series: Array<[number, number]> = [];
  rec.setLazy("a5.series", () => series.slice(-120));
  // Warm up and calibrate right away (a few ms of work) so a coverage window that starts a few
  // seconds after load still has a baseline to compare against.
  for (let k = 0; k < 30; k++) hotLoop(n);
  const th0 = Math.max(timeIt(() => hotLoop(n)), 0.05);
  n = Math.min(Math.max(Math.round((n * 1.0) / th0), 50_000), 5_000_000);
  const tr0 = Math.max(timeIt(() => refOp(1)), 0.05);
  reps = Math.min(Math.max(Math.round(1.0 / tr0), 1), 50);
  rec.set("a5.calibration", { n, reps });

  let baseline: number | undefined;
  const window: number[] = [];
  let inDrop = false;
  const sample = () => {
    if (document.hidden) return;
    const th = timeIt(() => hotLoop(n));
    const tr = Math.max(timeIt(() => refOp(reps)), 0.01);
    const ratio = th / tr;
    series.push([round(performance.now() / 1000, 1), round(ratio, 2)]);
    if (series.length > 600) series.shift();
    window.push(ratio);
    if (window.length > 4) window.shift();
    if (baseline === undefined) {
      if (window.length === 4) baseline = median(window);
      return;
    }
    const recent = window.slice(-3);
    const high = recent.length === 3 && recent.every((r) => r > baseline! * 3);
    if (high && !inDrop) {
      inDrop = true;
      rec.event("a5.jit_drop", { baseline: round(baseline, 2), ratio: round(ratio, 2) });
      rec.inc("a5.drops");
    } else if (inDrop && ratio < baseline * 1.8) {
      inDrop = false;
      rec.event("a5.jit_recover", { baseline: round(baseline, 2), ratio: round(ratio, 2) });
    } else if (!inDrop && ratio < baseline * 1.5) {
      baseline = baseline * 0.9 + ratio * 0.1;
    }
  };
  every(500, sample);
}

function median(xs: number[]): number {
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)] ?? 0;
}
