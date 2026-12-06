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
import { armRuntimePreviewTraps, startJitRatioMonitor, startWorkerLatencyProbe } from "./probes/inspector.js";
import { startTrap, trapAllowed } from "./probes/trap.js";
import { startAxMutationProbe } from "./probes/experimental.js";
import { isCrossOrigin } from "./prefix.js";
import { Recorder } from "./recorder.js";
import { hooks, idle, initPristineRealm, randomId, safe } from "./util.js";
import { deviceKey } from "./device.js";
import { type NoticeMode, noticeMode, noticeText, showNotice } from "./notice.js";

export interface ReDetectOptions {
  /** The site's public id (from your Reguard dashboard). */
  site: string;
  /**
   * A notice to automated agents, in the page as visually hidden text and in the console: "all"
   * (every page, hidden from screen readers) or "flagged" (once Reguard flags the visit). Off by default.
   */
  notice?: NoticeMode;
  /** The notice's text (default: a short Terms of Service notice). */
  noticeText?: string;
  /**
   * Where Reguard answers: a first-party path routed to it on this origin (default "/_s"), or its
   * full URL ("https://api.reguard.site/_s") to talk to it cross-origin.
   */
  prefix?: string;
  /**
   * Called when the verdict for this visit changes. Page-side reactions (hiding a feature, not
   * loading a chunk) are a convenience: enforce on the server, with reguard.
   */
  onVerdict?: (verdict: Verdict) => void;
  /** Keep a random device id in localStorage across visits (default false: one per page load). */
  persistentId?: boolean;
  /** What Reguard may receive from this page (see the integration guide, "Choosing what Reguard receives"). */
  collect?: ReDetectCollect;
  /**
   * Seconds a verdict may age while this page is calling the site's own API (set by
   * reguard as `data-fresh` when `block.require` is on). The SDK then reports at least this
   * often while the page makes same-origin calls, so the site's server keeps seeing a live page.
   * Default: none, the SDK reports only when it has something to say.
   */
  fresh?: number;
  /**
   * A parent domain for Reguard's cookies (e.g. "example.com"), so a verdict earned on
   * www.example.com is also sent to api.example.com. Checked by writing a cookie and reading it
   * back (browsers refuse public suffixes such as vercel.app); when that fails, cookies stay on
   * this host. Set by reguard as `data-cookie-domain`.
   */
  cookieDomain?: string;
  /**
   * "off": skip Reguard's checks for attached inspection tools on this site, for teams that attach an
   * IDE debugger to production pages. Set by `data-inspection="off"`. Default on.
   */
  inspection?: "on" | "off";
  /** The CSP nonce of Reguard's own script tag, passed on to the small scripts it loads. */
  nonce?: string;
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
  trapIntervalMs: 500,
  trapScope: "public",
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
  // A site policy, not monitoring: shown whether or not this visit reports (sampling, pauses).
  if (noticeMode(opts.notice) === "all") safe(() => showNotice(noticeText(opts.noticeText), "all"));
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

// After the collector refuses a start for being over the plan's monthly limit, this browser skips
// starts for a while: pages loaded past the limit then cost nothing at all.
const PAUSE_KEY = "_s_pause";
const OVER_LIMIT_PAUSE_MS = 60 * 60_000;

function paused(site: string): boolean {
  try {
    const until = Number(localStorage.getItem(`${PAUSE_KEY}:${site}`) ?? 0);
    return until > Date.now();
  } catch {
    return false;
  }
}

function pause(site: string, ms: number): void {
  try {
    localStorage.setItem(`${PAUSE_KEY}:${site}`, String(Date.now() + ms));
  } catch {
    /* no storage: the next page asks again */
  }
}

async function start(opts: ReDetectOptions): Promise<void> {
  const collect = resolveCollect(opts.collect, warn);
  const skipped = skipMatcher(collect.skip);
  // A page the site keeps out of Reguard: nothing starts, nothing is sent.
  if (skipped(location.pathname)) return;
  if (paused(opts.site)) return;
  const prefix = (opts.prefix ?? "/_s").replace(/\/+$/, "");
  const cross = isCrossOrigin(prefix, location.origin);
  const rec = new Recorder();
  safe(initPristineRealm);
  // A tab whose cookie was cleared keeps its visit: its last session goes back on at once, so the
  // page's own requests carry it while the script starts (the start below replaces it).
  safe(() => useCookieDomain(opts.cookieDomain));
  safe(() => {
    const tab = sessionStorage.getItem(TAB_KEY);
    if (tab && /^[a-f0-9]{24}$/.test(tab) && !cookieValue(document.cookie, "_s")) setCookie("_s", tab, 1800);
  });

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
    ...(opts.persistentId ? { persistent: true } : {}),
    // Only used together with the visitor's address: not sent when the site withholds addresses.
    ...(collect.addresses !== "off" ? { dk: deviceKey() } : {}),
    collect: collectReport(collect),
    ...(opts.fresh && opts.fresh > 0 ? { fresh: Math.round(opts.fresh) } : {}),
  };
  // Cross-origin, the browser can't send this page's `_s` cookie to Reguard: name it in the body, so
  // a reload still links to the same investigation.
  if (cross) {
    safe(() => {
      const prev = cookieValue(document.cookie, "_s");
      if (prev) initReq.prev = prev;
    });
  }
  // The tab remembers its last session too (until it closes), so its page loads stay one visit when
  // the cookie is cleared or blocked between them: the cookie wins whenever it's there.
  safe(() => {
    const tab = sessionStorage.getItem(TAB_KEY);
    if (tab && /^[a-f0-9]{24}$/.test(tab)) initReq.tab = tab;
  });
  /** Starts a session (null: refused, sampled out or unreachable; nothing further then). */
  const startSession = async (): Promise<InitResponse | null> => {
    try {
      const res = await nativeFetch(`${prefix}/v1/init`, jsonPost(initReq, cross));
      // 429: the site's plan is over its monthly limit (pause this browser for an hour).
      if (res.status === 429) safe(() => pause(opts.site, OVER_LIMIT_PAUSE_MS));
      // 204: sampled out; 403: site switched off or unknown. Either way: nothing further, no cookie.
      if (!res.ok || res.status === 204) return null;
      const s = (await res.json()) as InitResponse;
      return s?.sid ? s : null;
    } catch {
      rec.set("sdk.init_failed", true);
      return null;
    }
  };
  let verdictAt = -Infinity;
  let lastOutcome: Verdict["outcome"] = "insufficient_evidence";
  /**
   * Takes a session on: its first-party cookie (it lets the collector attribute this tab's requests
   * and link reloads into one investigation; security purpose only), the tab's memory of it, and the
   * verdict it starts with, so the site's server can tell a live page from a client that never ran
   * one before the first report. The page hears that first verdict too, so it can wait for it.
   */
  const adopt = (s: InitResponse) => {
    safe(() => setCookie("_s", s.sid, 1800));
    safe(() => sessionStorage.setItem(TAB_KEY, s.sid));
    if (s.verdict) {
      safe(() => setCookie("_sv", s.verdict!, 600));
      verdictAt = performance.now();
      const first = verdictOf(s.sid, s.verdict);
      if (first) {
        lastOutcome = first.outcome;
        safe(() => opts.onVerdict?.(first));
      }
    }
  };
  const started = await startSession();
  if (!started) return;
  let session: InitResponse = started;
  const config = { ...DEFAULT_CONFIG, ...session.config };
  adopt(session);

  safe(() => startCaptureProbes(rec, config.tarpitNodes));
  // JIT-ratio monitor: verified dead on current V8 (precise coverage no longer slows optimized
  // code, 2026-11-23), so it only runs as an opt-in experiment.
  if (config.experiments.includes("jit_ratio")) idle(() => startJitRatioMonitor(rec));
  if (config.experiments.includes("ax_mutation")) idle(() => startAxMutationProbe(rec));
  idle(() => startWorkerLatencyProbe(rec));
  // Once per tab: tools that read source maps (REA's fetcher, DevTools) find it on the tab's first
  // page, and later pages still name the script's own (static) map. Saves a request on every page after.
  const base = cross ? prefix : session.prefix || prefix;
  if (firstCanaryInTab()) safe(() => loadCanary(base, session.canary, opts.nonce));
  // The debugger trap, from its own script under /node_modules/ (see probes/trap.ts): armed once the
  // session exists, reporting through the same quiet news as everything else.
  if (config.debuggerTrap !== "off" && opts.inspection !== "off" && trapAllowed(config.trapScope)) {
    safe(() => startTrap(rec, `${base}/node_modules/reguard/${version}.js`, config.trapIntervalMs, opts.nonce));
  }

  let seq = 0;
  let stopped = false;
  let lastSentAt = -Infinity;
  let restarted = false;
  rec.setLazy("sdk.hidden", () => document.hidden);
  // Quiet mode (the collector sends `news`): report only when something a rule reads turns up, or when
  // the site's server needs a live page (`fresh`). A clean page costs its start and nothing more. The
  // debugger trap reports its pauses the same way once they end (SDK 0.9.5; before, it kept the heartbeat).
  const quiet = Array.isArray(config.news);
  const freshMs = opts.fresh && opts.fresh > 0 ? opts.fresh * 1000 : 0;
  const send = async (final = false) => {
    if (stopped) return;
    // A single-page app moved into a page the site keeps out of Reguard: stop for good, sending
    // nothing more (what was recorded since the last report is dropped with it).
    if (skipped(location.pathname)) {
      stopped = true;
      rec.onEvent = rec.onNews = undefined;
      hooks.apiCall = undefined;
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
    lastSentAt = performance.now();
    if (final) {
      navigator.sendBeacon?.(`${prefix}/v1/beacon`, new Blob([JSON.stringify(body)], { type: cross ? TEXT : "application/json" }));
      return;
    }
    try {
      const res = await nativeFetch(`${prefix}/v1/beacon`, jsonPost(body, cross));
      // The collector no longer knows this session (it restarted) or this origin: start a new
      // session once and report on it; a refused start (site off, origin not allowed) stops for good.
      if (res.status === 403) {
        const fresh = restarted ? null : ((restarted = true), await startSession());
        if (!fresh) {
          stopped = true;
          return;
        }
        session = fresh;
        adopt(fresh);
        return send(final);
      }
      const verdict = (await res.json()) as Verdict;
      // The signed verdict, for the site's own server to read (packages/node). First-party, short-lived.
      if (verdict.token) {
        safe(() => setCookie("_sv", verdict.token!, 600));
        verdictAt = performance.now();
      }
      if (verdict.outcome && verdict.outcome !== lastOutcome) {
        lastOutcome = verdict.outcome;
        safe(() => opts.onVerdict?.(verdict));
      }
      if (noticeMode(opts.notice) === "flagged" && verdict.claims?.length) safe(() => showNotice(noticeText(opts.noticeText), "flagged"));
    } catch {
      /* the next report resends the cumulative signals */
    }
  };
  let flushTimer: ReturnType<typeof setTimeout> | undefined;
  const flushIn = (ms: number) => {
    if (flushTimer !== undefined || stopped) return;
    flushTimer = setTimeout(() => {
      flushTimer = undefined;
      void send();
    }, ms);
  };
  if (quiet) {
    // News goes out promptly (tools often kill the browser right after their last evaluation), at
    // most one report every 2 s however much happens: never more than the old heartbeat.
    const NEWS_GAP_MS = 2000;
    rec.watch(config.news!);
    rec.onNews = () => flushIn(Math.max(lastSentAt === -Infinity ? 0 : 60, lastSentAt + NEWS_GAP_MS - performance.now()));
    // The page is using the site's API: keep its verdict fresh for the site's server. Sent at once
    // from inside the page's own call (no timer, which a background tab would throttle), one refresh
    // at a time: every `fresh` seconds on sites that require a live page, else once the verdict is
    // past half its 10 minutes. An idle tab sends nothing.
    const refreshAfterMs = freshMs || VERDICT_REFRESH_MS;
    let refreshing = false;
    hooks.apiCall = () => {
      if (refreshing || stopped || performance.now() - Math.max(lastSentAt, verdictAt) <= refreshAfterMs) return;
      refreshing = true;
      void send().finally(() => (refreshing = false));
    };
    if (rec.news) flushIn(0);
    else if (freshMs) flushIn(300);
    // The last report only if something a rule reads is still unsent.
    addEventListener("pagehide", () => {
      if (rec.news) void send(true);
    });
    return;
  }
  const loop = () => {
    if (stopped) return;
    void send();
    setTimeout(loop, config.beaconIntervalMs);
  };
  setTimeout(loop, 300);
  // High-value observations go out promptly: tools often kill the browser right after their last
  // evaluation, before the next periodic beacon.
  rec.onEvent = () => {
    if (seq === 0) return;
    flushIn(60);
  };
  addEventListener("pagehide", () => void send(true));
}

const TEXT = "text/plain;charset=UTF-8";

/** A start verdict's outcome and claims, read from its token (unverified: for the page's own use). */
function verdictOf(sid: string, token: string): Verdict | null {
  try {
    const body = token.split(".")[1] ?? "";
    const json = JSON.parse(atob(body.replace(/-/g, "+").replace(/_/g, "/"))) as { outcome?: Verdict["outcome"]; claims?: Verdict["claims"] };
    return json.outcome ? { sid, outcome: json.outcome, claims: json.claims ?? [], token } : null;
  } catch {
    return null;
  }
}
const TAB_KEY = "_s_tab";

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

/** Refresh the verdict on site activity once it is this old (half its 10 minutes). */
const VERDICT_REFRESH_MS = 300_000;

/** The cookie domain in use (validated), or undefined for this host only. */
let cookieDomain: string | undefined;

function setCookie(name: string, value: string, maxAgeSeconds: number): void {
  const secure = location.protocol === "https:" ? "; Secure" : "";
  const domain = cookieDomain ? `; domain=${cookieDomain}` : "";
  document.cookie = `${name}=${value}; path=/; SameSite=Lax; max-age=${maxAgeSeconds}${secure}${domain}`;
}

/**
 * Uses `domain` for Reguard's cookies when this page is on it and the browser accepts a cookie
 * there (it refuses public suffixes): a test cookie is written and read back. Host-only copies of
 * `_s` and `_sv` from before are removed, so the domain cookies are the ones sent.
 */
function useCookieDomain(domain: string | undefined): void {
  const d = domain?.trim().toLowerCase().replace(/^\./, "");
  if (!d) return;
  const host = location.hostname.toLowerCase();
  if (!(host === d || host.endsWith(`.${d}`))) {
    console.warn(`[reguard] cookieDomain "${d}" doesn't contain this page's host (${host}): cookies stay on this host`);
    return;
  }
  const secure = location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `_s_cd=1; path=/; SameSite=Lax; max-age=60${secure}; domain=${d}`;
  const ok = cookieValue(document.cookie, "_s_cd") === "1";
  document.cookie = `_s_cd=; path=/; max-age=0${secure}; domain=${d}`;
  if (!ok) {
    console.warn(`[reguard] the browser refused cookies for "${d}" (a public suffix?): cookies stay on this host`);
    return;
  }
  for (const name of ["_s", "_sv"]) document.cookie = `${name}=; path=/; max-age=0${secure}`;
  cookieDomain = d;
  hooks.cookieDomain = d;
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

function firstCanaryInTab(): boolean {
  try {
    if (sessionStorage.getItem("_s_canary")) return false;
    sessionStorage.setItem("_s_canary", "1");
    return true;
  } catch {
    return true; // no storage: every page loads it, as before
  }
}

// F1: a same-origin script whose response names a per-session source map (header + comment).
// Only an inspector or a source-map fetcher ever requests the map.
function loadCanary(prefix: string, canary: string, nonce?: string): void {
  const s = document.createElement("script");
  s.async = true;
  if (nonce) s.nonce = nonce;
  s.referrerPolicy = "origin";
  s.src = `${prefix}/c/${encodeURIComponent(canary)}.js`;
  (document.head ?? document.documentElement).appendChild(s);
}
