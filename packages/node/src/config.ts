// Option checking, shared by reguard() and the fetch/Next.js helpers. Runtime-neutral (no node:
// imports). Invalid options throw at startup with the option's path and a stable code, so a typo
// can never silently switch protection off; the Python and Go SDKs raise the same codes for the
// same inputs (sdks/conformance/vectors.json, configErrors).
import { type ClientIpMode, clientIpModeProblem, type CollectOptions, type CollectSettings, type Label, resolveCollect, type Stage } from "@re-detect/shared";
import { DEFAULT_PACE, type PaceConfig, type PaceRate } from "./core.js";

export type ConfigErrorCode = "unknown_option" | "removed_option" | "invalid_type" | "invalid_value" | "empty_list" | "out_of_range";

/** Thrown at startup for an option Reguard can't use. `option` is its path, e.g. "block.minStage". */
export class ReguardConfigError extends TypeError {
  readonly option: string;
  readonly code: ConfigErrorCode;
  constructor(option: string, code: ConfigErrorCode, detail: string) {
    super(`[reguard] ${option} ${detail}`);
    this.name = "ReguardConfigError";
    this.option = option;
    this.code = code;
  }
}

/** Why Reguard answered (or, in a dry run, would have answered) for the app. */
export type BlockReason = "flagged" | "flagged_server" | "require" | "pace";
export const BLOCK_REASONS: readonly BlockReason[] = ["flagged", "flagged_server", "require", "pace"];
export const LABELS: readonly Label[] = ["rea", "automated_exploration", "unauthorized_extraction"];
export const STAGES: readonly Stage[] = ["candidate", "alert", "enforce"];

const fail = (option: string, code: ConfigErrorCode, detail: string): never => {
  throw new ReguardConfigError(option, code, detail);
};
const show = (v: unknown) => (typeof v === "function" ? "a function" : JSON.stringify(v) ?? String(v));
const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const camel = (s: string) => s.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase());

/**
 * Refuses keys that aren't options, with a hint for renamed ones and Python-style spellings, and for
 * an option that belongs one level down (`nested`: `minStage` at the top is `block.minStage`).
 */
function checkKeys(
  obj: Record<string, unknown>,
  allowed: readonly string[],
  prefix: string,
  moved: Record<string, string> = {},
  nested?: { under: string; keys: readonly string[] },
): void {
  const like = (k: string) => (a: string) => a === camel(k).replace(/Seconds$|Secs$/, "Ms") || a === camel(k) || a.toLowerCase() === k.toLowerCase();
  for (const k of Object.keys(obj)) {
    if (obj[k] === undefined || allowed.includes(k)) continue;
    const path = prefix ? `${prefix}.${k}` : k;
    if (moved[k]) fail(path, "removed_option", `was removed: ${moved[k]}`);
    const here = allowed.find(like(k));
    const below = here ? undefined : nested?.keys.find(like(k));
    const hint = here ? `${prefix ? `${prefix}.` : ""}${here}` : below ? `${nested!.under}.${below}` : undefined;
    fail(path, "unknown_option", `isn't an option${hint ? ` (did you mean ${hint}?)` : ""}`);
  }
}

export function checkBoolean(v: unknown, option: string): boolean | undefined {
  if (v === undefined) return undefined;
  if (typeof v !== "boolean") fail(option, "invalid_type", `must be true or false (got ${show(v)})`);
  return v as boolean;
}

export function checkFunction<T>(v: unknown, option: string): T | undefined {
  if (v === undefined) return undefined;
  if (typeof v !== "function") fail(option, "invalid_type", `must be a function (got ${show(v)})`);
  return v as T;
}

function checkString(v: unknown, option: string): string | undefined {
  if (v === undefined) return undefined;
  if (typeof v !== "string") fail(option, "invalid_type", `must be a string (got ${show(v)})`);
  return v as string;
}

export function checkNumber(v: unknown, option: string, min: number, max: number, integer = true): number | undefined {
  if (v === undefined) return undefined;
  if (typeof v !== "number" || !Number.isFinite(v)) fail(option, "invalid_type", `must be a number (got ${show(v)})`);
  const n = v as number;
  if (integer && !Number.isInteger(n)) fail(option, "invalid_value", `must be a whole number (got ${n})`);
  if (n < min || n > max) fail(option, "out_of_range", `must be from ${min} to ${max} (got ${n})`);
  return n;
}

function checkOneOf<T extends string>(v: unknown, option: string, allowed: readonly T[]): T | undefined {
  if (v === undefined) return undefined;
  if (typeof v !== "string") fail(option, "invalid_type", `must be one of ${allowed.map((a) => `"${a}"`).join(", ")} (got ${show(v)})`);
  if (!allowed.includes(v as T)) fail(option, "invalid_value", `must be one of ${allowed.map((a) => `"${a}"`).join(", ")} (got ${show(v)})`);
  return v as T;
}

// URL path characters, without the comma that separates patterns in data-skip (as collect.skip).
const PATH_PATTERN = /^\/[\w\-.~%!$&'()*+;=:@/]{0,199}$/;
const MAX_PATHS = 50;

/** A list of path patterns ("/api/*"); a comma-separated string is accepted where `commas` is set. */
export function checkPaths(v: unknown, option: string, commas = false): string[] | undefined {
  if (v === undefined) return undefined;
  const list = commas && typeof v === "string" ? v.split(",").map((s) => s.trim()).filter(Boolean) : v;
  if (!Array.isArray(list)) fail(option, "invalid_type", `must be a list of paths like "/api/*" (got ${show(v)})`);
  const out: string[] = [];
  for (const p of list as unknown[]) {
    if (typeof p !== "string" || !PATH_PATTERN.test(p)) fail(option, "invalid_value", `has an entry that isn't a path starting with "/": ${show(p)}`);
    out.push(p as string);
  }
  if (out.length > MAX_PATHS) fail(option, "out_of_range", `can hold at most ${MAX_PATHS} paths (got ${out.length})`);
  return out;
}

/** collect, checked strictly (the browser's resolveCollect stays lenient: it must never throw into a page). */
export function checkCollect(v: unknown, option = "collect"): CollectSettings {
  if (v === undefined || v === null) return resolveCollect(undefined);
  if (!isObject(v)) fail(option, "invalid_type", `must be an object (got ${show(v)})`);
  const c = v as Record<string, unknown>;
  checkKeys(c, ["pages", "addresses", "behavior", "requests", "skip"], option);
  checkOneOf(c.pages, `${option}.pages`, ["masked", "hashed", "off"] as const);
  checkOneOf(c.addresses, `${option}.addresses`, ["hashed", "off"] as const);
  checkBoolean(c.behavior, `${option}.behavior`);
  checkBoolean(c.requests, `${option}.requests`);
  const skip = checkPaths(c.skip, `${option}.skip`, true);
  return resolveCollect({ ...(c as CollectOptions), ...(skip ? { skip } : {}) });
}

export type ClientIpOption<Req> = ClientIpMode | ((req: Req) => string | undefined | null);

export function checkClientIp<Req>(v: unknown, option = "clientIp"): ClientIpOption<Req> {
  if (v === undefined) return "auto";
  if (typeof v === "function") return v as (req: Req) => string | undefined;
  const problem = clientIpModeProblem(v);
  if (problem) fail(option, typeof v === "object" && v !== null ? "invalid_value" : "invalid_type", problem);
  return v as ClientIpMode;
}

const DOMAIN = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** A parent domain for Reguard's cookies ("example.com" or ".example.com"), normalized without the dot. */
export function checkCookieDomain(v: unknown, option = "cookieDomain"): string | undefined {
  const s = checkString(v, option);
  if (s === undefined) return undefined;
  const d = s.trim().toLowerCase().replace(/^\./, "");
  if (!DOMAIN.test(d)) fail(option, "invalid_value", `must be a domain like "example.com" (got ${show(s)})`);
  return d;
}

export function checkCollector(v: unknown, option = "collector"): string | undefined {
  const s = checkString(v, option);
  if (s === undefined) return undefined;
  if (!/^https?:\/\/[^/?#\s]+(?:\/[^?#\s]*)?$/i.test(s)) fail(option, "invalid_value", `must be an http(s) URL (got ${show(s)})`);
  return s;
}

export interface LoggerLike {
  warn(message: string): void;
  error(message: string): void;
  info?(message: string): void;
  debug?(message: string): void;
}

export function checkLogger(v: unknown, option = "logger"): LoggerLike | false | undefined {
  if (v === undefined || v === false) return v as undefined | false;
  if (!isObject(v) && typeof v !== "function") fail(option, "invalid_type", `must be an object with warn and error methods, or false (got ${show(v)})`);
  const l = v as Record<string, unknown>;
  if (typeof l.warn !== "function" || typeof l.error !== "function") fail(option, "invalid_value", "must have warn and error methods");
  return v as LoggerLike;
}

// ---------------------------------------------------------------------------------------------
// block
// ---------------------------------------------------------------------------------------------

export interface BlockBase {
  /** Only claims with these labels block (default: any label). */
  labels?: readonly Label[];
  /** Status for flagged visitors (default 429). Pace and require answers are always 429. */
  status?: number;
  /** Least stage that blocks (default "candidate": rules still on trial count too). */
  minStage?: Stage;
  /**
   * Decide, report and call onBlock, but never answer for the app: `true` for every reason, or a
   * list of reasons (["require", "pace"]) to roll out one at a time. The decision is on the request
   * (req.reguardDecision) and in the dashboard as "would have blocked".
   */
  dryRun?: boolean | readonly BlockReason[];
  /** Paths never blocked, paced or required, e.g. webhooks and health checks (["/webhooks/*"]). */
  allow?: readonly string[];
  /** Routes that need a live Reguard page (see the docs, "Require a live page"). reguard() only. */
  require?: readonly string[];
  requireMaxAgeMs?: number;
  requireGraceMs?: number;
  requireGraceRequests?: number;
  requireGracePages?: number;
  requireRefreshRequests?: number;
  requireRefreshMs?: number;
  /** Slow down clients faster than a person (default on with block; false turns it off). */
  pace?: boolean | { documents?: Partial<PaceRate>; api?: Partial<PaceRate>; notFound?: Partial<PaceRate> };
}

export interface BlockConfig {
  labels?: readonly Label[];
  status: number;
  minStage: Stage;
  dryRun: ReadonlySet<BlockReason>;
  allow: readonly string[];
  require?: readonly string[];
  maxAgeMs: number;
  graceMs: number;
  graceRequests: number;
  gracePages: number;
  refreshRequests: number;
  refreshMs: number;
  pace: PaceConfig | null;
  allowIf?: (...a: never[]) => unknown;
  respond?: (...a: never[]) => unknown;
  onBlock?: (...a: never[]) => unknown;
}

const BLOCK_KEYS = [
  "labels", "status", "minStage", "dryRun", "allow", "allowIf", "respond", "onBlock", "require", "requireMaxAgeMs", "requireGraceMs",
  "requireGraceRequests", "requireGracePages", "requireRefreshRequests", "requireRefreshMs", "pace",
] as const;

function checkRate(v: unknown, option: string, base: PaceRate): PaceRate {
  if (v === undefined) return base;
  if (!isObject(v)) fail(option, "invalid_type", `must be { burst, perSecond } (got ${show(v)})`);
  const r = v as Record<string, unknown>;
  checkKeys(r, ["burst", "perSecond"], option);
  const burst = checkNumber(r.burst, `${option}.burst`, 1, 100_000) ?? base.burst;
  const perSecond = checkNumber(r.perSecond, `${option}.perSecond`, 0.001, 10_000, false) ?? base.perSecond;
  return { burst, perSecond };
}

/** `block` (true, false or options) as the middleware uses it; null when blocking is off. */
export function checkBlock(v: unknown, option = "block", runtime: "node" | "fetch" = "node"): BlockConfig | null {
  if (v === undefined || v === false || v === null) return null;
  if (v !== true && !isObject(v)) fail(option, "invalid_type", `must be true, false or an object (got ${show(v)})`);
  const b = (v === true ? {} : v) as Record<string, unknown>;
  checkKeys(b, BLOCK_KEYS, option);
  if (runtime === "fetch") {
    for (const k of ["require", "requireMaxAgeMs", "requireGraceMs", "requireGraceRequests", "requireGracePages", "requireRefreshRequests", "requireRefreshMs"])
      if (b[k] !== undefined) fail(`${option}.${k}`, "invalid_value", "needs reguard() in a Node server (it keeps page grace in memory across requests); the edge helpers can't enforce it");
  }
  let labels: readonly Label[] | undefined;
  if (b.labels !== undefined) {
    if (!Array.isArray(b.labels)) fail(`${option}.labels`, "invalid_type", `must be a list of labels (got ${show(b.labels)})`);
    const list = b.labels as unknown[];
    if (!list.length) fail(`${option}.labels`, "empty_list", "is empty; leave it out to block on any label");
    for (const l of list) checkOneOf(l, `${option}.labels`, LABELS);
    labels = list as Label[];
  }
  let dryRun: Set<BlockReason> = new Set();
  if (b.dryRun === true) dryRun = new Set(BLOCK_REASONS);
  else if (Array.isArray(b.dryRun)) {
    if (!b.dryRun.length) fail(`${option}.dryRun`, "empty_list", "is empty; use false, true, or a list of reasons");
    for (const r of b.dryRun) dryRun.add(checkOneOf(r, `${option}.dryRun`, BLOCK_REASONS)!);
  } else if (b.dryRun !== undefined && b.dryRun !== false) fail(`${option}.dryRun`, "invalid_type", `must be true, false or a list of reasons (got ${show(b.dryRun)})`);
  const require = checkPaths(b.require, `${option}.require`);
  let pace: PaceConfig | null = { ...DEFAULT_PACE };
  if (b.pace === false) pace = null;
  else if (b.pace !== undefined && b.pace !== true) {
    if (!isObject(b.pace)) fail(`${option}.pace`, "invalid_type", `must be true, false or an object (got ${show(b.pace)})`);
    const p = b.pace as Record<string, unknown>;
    checkKeys(p, ["documents", "api", "notFound"], `${option}.pace`);
    pace = {
      documents: checkRate(p.documents, `${option}.pace.documents`, DEFAULT_PACE.documents),
      api: checkRate(p.api, `${option}.pace.api`, DEFAULT_PACE.api),
      notFound: checkRate(p.notFound, `${option}.pace.notFound`, DEFAULT_PACE.notFound),
    };
  }
  return {
    labels,
    status: checkNumber(b.status, `${option}.status`, 400, 599) ?? 429,
    minStage: checkOneOf(b.minStage, `${option}.minStage`, STAGES) ?? "candidate",
    dryRun,
    allow: checkPaths(b.allow, `${option}.allow`) ?? [],
    require: require?.length ? require : undefined,
    maxAgeMs: checkNumber(b.requireMaxAgeMs, `${option}.requireMaxAgeMs`, 1_000, 600_000) ?? 60_000,
    graceMs: checkNumber(b.requireGraceMs, `${option}.requireGraceMs`, 0, 600_000) ?? 15_000,
    graceRequests: checkNumber(b.requireGraceRequests, `${option}.requireGraceRequests`, 0, 100_000) ?? 30,
    gracePages: checkNumber(b.requireGracePages, `${option}.requireGracePages`, 0, 1_000) ?? 3,
    refreshRequests: checkNumber(b.requireRefreshRequests, `${option}.requireRefreshRequests`, 0, 100_000) ?? 30,
    refreshMs: checkNumber(b.requireRefreshMs, `${option}.requireRefreshMs`, 0, 600_000) ?? 10_000,
    pace,
    allowIf: checkFunction(b.allowIf, `${option}.allowIf`),
    respond: checkFunction(b.respond, `${option}.respond`),
    onBlock: checkFunction(b.onBlock, `${option}.onBlock`),
  };
}

// ---------------------------------------------------------------------------------------------
// reguard() options
// ---------------------------------------------------------------------------------------------

export const NODE_OPTION_KEYS = [
  "key", "previousKey", "collector", "inject", "block", "sourceMaps", "ignore", "ignoreIf", "collect", "watchSessionless", "clientIp",
  "cookieDomain", "debug", "logger", "timeoutMs", "fetch", "onError", "flushIntervalMs",
] as const;

export const MOVED_OPTIONS: Record<string, string> = {
  forward: "use collect: { requests: false } to stop request summaries",
};

export interface CheckedOptions<Req> {
  key?: string;
  previousKey?: string;
  collector?: string;
  inject: boolean;
  block: BlockConfig | null;
  sourceMaps?: "deny" | "allow";
  ignore: string[];
  ignoreIf?: (req: Req) => boolean;
  collect: CollectSettings;
  watchSessionless: boolean;
  clientIp: ClientIpOption<Req>;
  cookieDomain?: string;
  debug?: boolean;
  logger?: LoggerLike | false;
  timeoutMs: number;
  fetch?: typeof fetch;
  onError?: (error: unknown) => void;
  flushIntervalMs: number;
}

/** Every reguard() option checked; throws ReguardConfigError on the first problem. */
export function checkOptions<Req>(options: unknown): CheckedOptions<Req> {
  if (options === undefined || options === null) options = {};
  if (!isObject(options)) fail("options", "invalid_type", `must be an object (got ${show(options)})`);
  const o = options as Record<string, unknown>;
  checkKeys(o, NODE_OPTION_KEYS, "", MOVED_OPTIONS, { under: "block", keys: BLOCK_KEYS });
  if (typeof o.ignore === "function") fail("ignore", "invalid_type", "is now a list of paths; use ignoreIf for a function");
  return {
    key: checkString(o.key, "key"),
    previousKey: checkString(o.previousKey, "previousKey"),
    collector: checkCollector(o.collector),
    inject: checkBoolean(o.inject, "inject") ?? true,
    block: checkBlock(o.block),
    sourceMaps: checkOneOf(o.sourceMaps, "sourceMaps", ["deny", "allow"] as const),
    ignore: checkPaths(o.ignore, "ignore") ?? [],
    ignoreIf: checkFunction(o.ignoreIf, "ignoreIf"),
    collect: checkCollect(o.collect),
    watchSessionless: checkBoolean(o.watchSessionless, "watchSessionless") ?? true,
    clientIp: checkClientIp<Req>(o.clientIp),
    cookieDomain: checkCookieDomain(o.cookieDomain),
    debug: checkBoolean(o.debug, "debug"),
    logger: checkLogger(o.logger),
    timeoutMs: checkNumber(o.timeoutMs, "timeoutMs", 100, 120_000) ?? 10_000,
    fetch: checkFunction(o.fetch, "fetch"),
    onError: checkFunction(o.onError, "onError"),
    flushIntervalMs: checkNumber(o.flushIntervalMs, "flushIntervalMs", 10, 3_600_000) ?? 2_000,
  };
}
