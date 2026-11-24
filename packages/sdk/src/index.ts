import {
  collectReport,
  cookieValue,
  normalizeEndpoint,
  resolveCollect,
  skipMatcher,
  WIRE_VERSION,
  type BeaconRequest,
  type InitRequest,
  type InitResponse,
  type SdkConfig,
  type Verdict,
} from "@re-detect/shared";
import { startBehaviorTelemetry, startCaptureProbes } from "./probes/activity.js";
import { collectStackTells, startEmulationWatch } from "./probes/environment.js";
import { startFrameworkProbes } from "./probes/framework.js";
import {
  armRuntimePreviewTraps,
  startDebuggerTrap,
  startJitRatioMonitor,
  startWorkerLatencyProbe,
} from "./probes/inspector.js";
import { startAxMutationProbe } from "./probes/experimental.js";
import { isCrossOrigin } from "./prefix.js";
import { Recorder } from "./recorder.js";
import { idle, initPristineRealm, randomId, safe } from "./util.js";

export interface ReDetectOptions {
  /** The site's public id (from your Reguard dashboard). */
  site: string;
  /**
   * Where Reguard answers: a first-party path routed to it on this origin (default "/_s"), or its
   * full URL ("https://api.reguard.site/_s") to talk to it cross-origin.
   */
  prefix?: string;
  /**
   * Called when the verdict for this visit changes. Page-side reactions (hiding a feature, not
   * loading a chunk) are a convenience: enforce on the server, with @re-detect/node.
   */
  onVerdict?: (verdict: Verdict) => void;
  /** Keep a random device id in localStorage across visits (default false: one per page load). */
  persistentId?: boolean;
  /** What Reguard may receive from this page (see the integration guide, "Choosing what Reguard receives"). */
  collect?: ReDetectCollect;
}

export interface ReDetectCollect {
  /** The page's address: "masked" (ids, emails, long tokens replaced; default), "hashed" or "off" (not sent). */
  pages?: "masked" | "hashed" | "off";
  /** "off": Reguard keeps no address for this visit, not even a hash. Default "hashed". */
  addresses?: "hashed" | "off";
  /** false: no click, key, scroll or pointer timings. Default true. */
  behavior?: boolean;
  /** Pages the SDK never runs on: `*` matches anything; "/account/*" also covers "/account". */
  skip?: string[];
}

declare const __RE_DETECT_VERSION__: string;
/** The SDK's version (sent to the collector with every session). */
export const version: string = typeof __RE_DETECT_VERSION__ === "string" ? __RE_DETECT_VERSION__ : "dev";

const STARTED = Symbol.for("re-detect.started");

// Captured before probes wrap `fetch`, so our own traffic never trips our own stack checks.
const nativeFetch = window.fetch.bind(window);

const DEFAULT_CONFIG: SdkConfig = {
  debuggerTrap: "main",
  trapIntervalMs: 200,
  tarpitNodes: 0,
  beaconIntervalMs: 2000,
  experiments: [],
};

/**
 * Start observing this page. Idempotent (a second call does nothing) and never throws into the
 * host page: every probe is isolated, and a collector that refuses or can't be reached just means
 * the page carries on unobserved.
 */
export async function init(opts: ReDetectOptions): Promise<void> {
  const g = globalThis as unknown as Record<symbol, boolean>;
  if (g[STARTED] || typeof window === "undefined" || !opts?.site) return;
  g[STARTED] = true;
  try {
    await start(opts);
  } catch {
    /* never surface into the host page */
  }
}

const warned = new Set<string>();
function warn(message: string): void {
  if (warned.has(message)) return;
  warned.add(message);
  try {
    console.warn(`[reguard] ${message}`);
  } catch {
    /* no console */
  }
}

async function start(opts: ReDetectOptions): Promise<void> {
  const collect = resolveCollect(opts.collect, warn);
  const skipped = skipMatcher(collect.skip);
  // A page the site keeps out of Reguard: nothing starts, nothing is sent.
  if (skipped(location.pathname)) return;
  const prefix = (opts.prefix ?? "/_s").replace(/\/+$/, "");
  const cross = isCrossOrigin(prefix, location.origin);
  const rec = new Recorder();
  safe(initPristineRealm);

  // Probes that must observe from the very start (and that need no server config).
  safe(() => armRuntimePreviewTraps(rec));
  safe(() => startFrameworkProbes(rec));
  safe(() => startEmulationWatch(rec));
  if (collect.behavior) safe(() => startBehaviorTelemetry(rec));
  idle(() => collectStackTells(rec));

  const labRun = labRunTag();
  const initReq: InitRequest = {
    v: WIRE_VERSION,
    site: opts.site,
    sdk: version,
    labRun,
    // Masked here, before it leaves the page: /orders/1234 → /orders/:n. Not sent at all when the
    // site keeps its page addresses to itself (the browser has no key to hash them with).
    path: collect.pages === "masked" ? normalizeEndpoint(location.pathname).slice(0, 256) : undefined,
    deviceId: opts.persistentId ? persistentDeviceId() : randomId(10),
    collect: collectReport(collect),
  };
  // Cross-origin, the browser can't send this page's `_s` cookie to Reguard: name it in the body, so
  // a reload still links to the same investigation.
  if (cross) {
    safe(() => {
      const prev = cookieValue(document.cookie, "_s");
      if (prev) initReq.prev = prev;
    });
  }
  let session: InitResponse;
  try {
    const res = await nativeFetch(`${prefix}/v1/init`, jsonPost(initReq, cross));
    // 204: sampled out; 403: site switched off or unknown. Either way: nothing further, no cookie.
    if (!res.ok || res.status === 204) return;
    session = (await res.json()) as InitResponse;
    if (!session?.sid) return;
  } catch {
    rec.set("sdk.init_failed", true);
    return;
  }
  const config = { ...DEFAULT_CONFIG, ...session.config };
  // First-party session cookie: lets the collector attribute this tab's requests (documents, APIs,
  // assets) to the session and link reloads into one investigation. Security purpose only.
  safe(() => setCookie("_s", session.sid, 1800));

  safe(() => startCaptureProbes(rec, config.tarpitNodes));
  // JIT-ratio monitor: verified dead on current V8 (precise coverage no longer slows optimized
  // code, 2026-11-23), so it only runs as an opt-in experiment.
  if (config.experiments.includes("jit_ratio")) idle(() => startJitRatioMonitor(rec));
  if (config.experiments.includes("ax_mutation")) idle(() => startAxMutationProbe(rec));
  idle(() => startWorkerLatencyProbe(rec));
  safe(() => loadCanary(cross ? prefix : session.prefix || prefix, session.canary));

  let seq = 0;
  let trapStarted = false;
  let stopped = false;
  let lastOutcome: Verdict["outcome"] = "insufficient_evidence";
  rec.setLazy("sdk.hidden", () => document.hidden);
  // Heartbeat every interval (even when nothing changed): the collector treats a visible session
  // that falls silent without a pagehide as frozen, e.g. paused in a debugger nobody resumes.
  const send = async (final = false) => {
    if (stopped) return;
    // A single-page app moved into a page the site keeps out of Reguard: stop for good, sending
    // nothing more (what was recorded since the last report is dropped with it).
    if (skipped(location.pathname)) {
      stopped = true;
      rec.onEvent = undefined;
      rec.snapshot();
      return;
    }
    const { signals, events } = rec.snapshot();
    const body: BeaconRequest = {
      v: WIRE_VERSION,
      sid: session.sid,
      token: session.token,
      seq: seq++,
      t: Math.round(performance.now()),
      signals,
      events,
      final,
    };
    if (final) {
      navigator.sendBeacon?.(`${prefix}/v1/beacon`, new Blob([JSON.stringify(body)], { type: cross ? TEXT : "application/json" }));
      return;
    }
    try {
      const res = await nativeFetch(`${prefix}/v1/beacon`, jsonPost(body, cross));
      const verdict = (await res.json()) as Verdict;
      // The signed verdict, for the site's own server to read (packages/node). First-party, short-lived.
      if (verdict.token) safe(() => setCookie("_sv", verdict.token!, 600));
      // Arm the debugger trap only once the collector has a baseline for this session, so a
      // pause nobody resumes always shows up as a stalled session rather than a missing one.
      if (!trapStarted) {
        trapStarted = true;
        safe(() => startDebuggerTrap(rec, config.debuggerTrap, config.trapIntervalMs));
      }
      if (verdict.outcome && verdict.outcome !== lastOutcome) {
        lastOutcome = verdict.outcome;
        safe(() => opts.onVerdict?.(verdict));
      }
    } catch {
      /* the next beacon resends the cumulative signals */
    }
  };
  const loop = () => {
    if (stopped) return;
    void send();
    setTimeout(loop, config.beaconIntervalMs);
  };
  setTimeout(loop, 300);
  // High-value observations go out promptly: tools often kill the browser right after their last
  // evaluation, before the next periodic beacon.
  let flushTimer: ReturnType<typeof setTimeout> | undefined;
  rec.onEvent = () => {
    if (flushTimer !== undefined || seq === 0) return;
    flushTimer = setTimeout(() => {
      flushTimer = undefined;
      void send();
    }, 60);
  };
  addEventListener("pagehide", () => void send(true));
}

const TEXT = "text/plain;charset=UTF-8";

/**
 * Same-origin: JSON with this origin's cookies (the `_s` session cookie links reloads). Cross-origin:
 * no credentials, and text/plain so it stays a simple request (no preflight); the collector parses
 * the body as JSON either way.
 */
function jsonPost(body: unknown, cross: boolean): RequestInit {
  return {
    method: "POST",
    headers: { "content-type": cross ? TEXT : "application/json" },
    body: JSON.stringify(body),
    credentials: cross ? "omit" : "same-origin",
    keepalive: true,
    // The page's own address never rides along in the Referer header: the origin only.
    referrerPolicy: "origin",
  };
}

// Reguard's own verification runs tag the entry URL (`?lab_run=`); keep the tag for later documents
// in the same tab. The hosted collector ignores it in production.
function labRunTag(): string | undefined {
  const fromUrl = new URLSearchParams(location.search).get("lab_run");
  try {
    if (fromUrl) sessionStorage.setItem("_s_lab_run", fromUrl);
    return fromUrl ?? sessionStorage.getItem("_s_lab_run") ?? undefined;
  } catch {
    return fromUrl ?? undefined;
  }
}

function setCookie(name: string, value: string, maxAgeSeconds: number): void {
  const secure = location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${name}=${value}; path=/; SameSite=Lax; max-age=${maxAgeSeconds}${secure}`;
}

function persistentDeviceId(): string {
  try {
    const k = "_s_did";
    const existing = localStorage.getItem(k);
    if (existing) return existing;
    const id = randomId(10);
    localStorage.setItem(k, id);
    return id;
  } catch {
    return "nostorage";
  }
}

// F1: a same-origin script whose response names a per-session source map (header + comment).
// Only an inspector or a source-map fetcher ever requests the map.
function loadCanary(prefix: string, canary: string): void {
  const s = document.createElement("script");
  s.async = true;
  s.referrerPolicy = "origin";
  s.src = `${prefix}/c/${encodeURIComponent(canary)}.js`;
  (document.head ?? document.documentElement).appendChild(s);
}
