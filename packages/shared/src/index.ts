/**
 * Wire contract between the SDK (packages/sdk), the server package (packages/node) and Reguard's
 * collector and detection model. Probe ids are stable strings; renaming one is a breaking change
 * for stored datasets, so add new ids instead.
 */

export const WIRE_VERSION = 1;

/** Timestamped observation recorded by a probe (ms since page time origin). */
export interface ProbeEvent {
  /** Probe id, e.g. "a3.gap" or "b.mark_target". */
  id: string;
  t: number;
  data?: Record<string, unknown>;
}

/** Cumulative, last-write-wins measurements (the SDK resends the full map each beacon). */
export type Signals = Record<string, unknown>;

export interface InitRequest {
  v: number;
  site: string;
  /** This browser's previous session id (the `_s` cookie), for linking reloads when the cookie can't travel (cross-origin script). */
  prev?: string;
  /**
   * The session this tab's previous page load started (sessionStorage `_s_tab`, script 0.9.3+): page
   * loads in one tab stay one investigation when the `_s` cookie is cleared or blocked between them.
   */
  tab?: string;
  /** SDK version (packages/sdk/package.json). */
  sdk?: string;
  /** Verification-run id from the `lab_run` query parameter; the hosted collector ignores it. */
  labRun?: string;
  /**
   * The page's path, masked before it leaves the browser (ids, emails and long tokens replaced);
   * absent when the site keeps its page addresses to itself (`collect.pages` "hashed" or "off").
   */
  path?: string;
  deviceId: string;
  /** Whether `deviceId` persists across visits (the site turned on `persistentId`; SDK 0.9+). */
  persistent?: boolean;
  /**
   * A hash of this device's traits (screen, time zone, languages, cores, memory; SDK 0.9+), never the
   * traits themselves. The collector keeps it only for visitors it catches, to recognize their next
   * session without cookies.
   */
  dk?: string;
  /** The site's data choices (SDK 0.6+), so the collector honours them and reviewers see them. */
  collect?: CollectReport;
  /** Seconds between verdict refreshes the site asks for (data-fresh, block.require): never sampled out (SDK 0.8+). */
  fresh?: number;
}

export interface InitResponse {
  sid: string;
  token: string;
  /** A signed verdict with no claims for this session (collector 0.8+): the SDK sets it as `_sv` at once. */
  verdict?: string;
  /** Canary token used for the first-party source-map tripwire (F1). */
  canary: string;
  /** First-party prefix the collector is reachable at on this origin, e.g. "/_s". */
  prefix: string;
  config: SdkConfig;
}

export interface SdkConfig {
  /**
   * The debugger trap (SDK 0.9.5+: served under /node_modules/, which Chrome DevTools ignore-lists, so
   * DevTools doesn't stop there while tools that turn the Debugger on without ignore lists do).
   * "worker" is read as "main".
   */
  debuggerTrap: "main" | "worker" | "off";
  /** Period of the debugger trap; shorter catches briefer debugger attachments. */
  trapIntervalMs: number;
  /** Where the trap runs: "public" (default) skips localhost, private addresses and .local/.test hosts; "all" (lab) runs anywhere. */
  trapScope?: "public" | "all";
  /** Hidden display:none nodes that make DOM snapshots expensive (E tarpit). 0 disables. */
  tarpitNodes: number;
  beaconIntervalMs: number;
  /** Opt-in experimental probes (research), e.g. "ax_mutation", "jit_ratio". */
  experiments: string[];
  /**
   * Quiet mode (SDK 0.7+): the browser signal and event ids some rule reads. The SDK reports only when
   * one of these turns up (plus refreshes a site's server asks for) instead of every
   * `beaconIntervalMs`; from SDK 0.9.5 also with the debugger trap on. Absent: the periodic heartbeat.
   */
  news?: string[];
}

export interface BeaconRequest {
  v: number;
  sid: string;
  token: string;
  seq: number;
  /** ms since page time origin when the beacon was built. */
  t: number;
  signals: Signals;
  events: ProbeEvent[];
  final?: boolean;
}

/**
 * Positive labels are kept separate: detecting automation does not establish REA usage, and
 * neither establishes extraction. Everything else (DevTools, QA automation, assistive technology,
 * curious customers) is negative unless it meets one of these definitions.
 */
export type Label = "rea" | "automated_exploration" | "unauthorized_extraction";

/**
 * Decision outcomes. Uncertainty never becomes an accusation: without a validated alert the
 * outcome is insufficient_evidence and the session keeps being observed.
 */
export type Outcome = "insufficient_evidence" | "review" | "restrict";

/**
 * What the page learns after each beacon. Rule internals and evidence stay server-side, where
 * reviewers see them; `token` is the signed form the site's own server verifies (packages/node).
 */
export interface Verdict {
  sid: string;
  outcome: Outcome;
  /** Claims the investigation currently meets, shadow (`candidate`) ones included. */
  claims?: VerdictClaim[];
  token?: string;
}

export * from "./exchange.js";
export * from "./verdict.js";
export * from "./keys.js";
export * from "./tools.js";
export * from "./collect.js";
export * from "./allowance.js";
export * from "./address.js";
export * from "./paths.js";
export * from "./webhooks.js";
import type { VerdictClaim } from "./verdict.js";
import type { CollectReport } from "./collect.js";
