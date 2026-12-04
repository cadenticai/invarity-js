// Runtime-neutral pieces (no node: imports), shared by the Node middleware and the fetch/Next.js
// helpers, which may run on the edge runtime.
import { type CollectSettings, collectAttributes, cookieValue, type Label, SESSION_COOKIE, type Stage, VERDICT_COOKIE, type VerdictClaim, type VerdictPayload, verifyVerdict } from "@re-detect/shared";
import type { BlockConfig, BlockReason } from "./config.js";

/** Where a verdict's claims came from: the visitor's browser (a signed cookie), your server's summaries, or both. */
export type VerdictSource = "browser" | "server" | "both";

export interface Verdict extends VerdictPayload {
  /** Where the claims came from. */
  source: VerdictSource;
  /**
   * The visitor's id (collector 0.9+; null from older ones): stable across its page loads, signed
   * by Reguard. Look it up with `reguardApi().visitor(id)`, or match it to webhook events.
   */
  visitor: string | null;
  /**
   * Whether there is a claim for one of `labels` (default: any) at `minStage` or above (default
   * "candidate", i.e. including rules still on trial).
   */
  flagged(options?: { labels?: readonly Label[] | Label; minStage?: Stage }): boolean;
}

export const STAGE_RANK: Record<Stage, number> = { candidate: 0, alert: 1, enforce: 2 };

/** A visitor id as the collector issues them (`vis_` and 22 characters); anything else is ignored. */
export const visitorIdOf = (v: unknown): string | undefined => (typeof v === "string" && /^vis_[\w-]{22}$/.test(v) ? v : undefined);

export function withFlagged(p: VerdictPayload, source: VerdictSource = "browser"): Verdict {
  return {
    ...p,
    source,
    visitor: visitorIdOf(p.vid) ?? null,
    flagged({ labels, minStage = "candidate" } = {}) {
      const want = typeof labels === "string" ? [labels] : labels?.length ? labels : undefined;
      const rank = STAGE_RANK[minStage] ?? 0;
      return p.claims.some((c) => (STAGE_RANK[c.stage] ?? -1) >= rank && (!want || want.includes(c.label)));
    },
  };
}

/** A browser verdict with claims the collector pushed to your server added (deduplicated by rule). */
export function mergeVerdicts(browser: Verdict | null, pushed: Verdict | null): Verdict | null {
  if (!pushed) return browser;
  if (!browser) return withFlagged(pushed, "server");
  const rules = new Set(browser.claims.map((c) => `${c.rule}|${c.label}|${c.stage}`));
  const claims = [...browser.claims, ...pushed.claims.filter((c) => !rules.has(`${c.rule}|${c.label}|${c.stage}`))];
  const { source: _s, flagged: _f, visitor: _v, ...payload } = browser;
  const vid = visitorIdOf(payload.vid) ?? visitorIdOf(pushed.vid);
  return withFlagged({ ...payload, ...(vid ? { vid } : {}), claims, outcome: claims.length && payload.outcome === "insufficient_evidence" ? "review" : payload.outcome }, "both");
}

/** Verify the visitor's verdict from a Cookie header. Null when absent, forged, expired or another session's. */
export async function readVerdictFrom(secret: string, site: string, cookieHeader: string | null | undefined): Promise<Verdict | null> {
  const token = cookieValue(cookieHeader, VERDICT_COOKIE);
  if (!token) return null;
  const p = await verifyVerdict(secret, token, { site, sid: cookieValue(cookieHeader, SESSION_COOKIE) });
  return p ? withFlagged(p) : null;
}

/**
 * Whether a verdict cookie that didn't verify looks current (right site, this session, not expired):
 * then its signature is what failed, which means a wrong or rotated key, not a stale cookie.
 */
export function looksCurrent(site: string, cookieHeader: string | null | undefined, now = Date.now()): boolean {
  const token = cookieValue(cookieHeader, VERDICT_COOKIE);
  const parts = token?.split(".");
  if (parts?.length !== 3 || parts[0] !== "v1") return false;
  try {
    const json = atob(parts[1]!.replace(/-/g, "+").replace(/_/g, "/"));
    const p = JSON.parse(json) as Partial<VerdictPayload>;
    return p.site === site && typeof p.exp === "number" && p.exp > now && p.sid === cookieValue(cookieHeader, SESSION_COOKIE);
  } catch {
    return false;
  }
}

export const DEFAULT_COLLECTOR = "https://api.reguard.site";

/** The collector's base URL without a trailing slash or `/_s`. */
export function collectorBase(collector: string | undefined): string {
  return (collector ?? DEFAULT_COLLECTOR).replace(/\/+$/, "").replace(/\/_s$/, "");
}

export function envValue(name: string): string | undefined {
  return typeof process !== "undefined" && process.env ? process.env[name] : undefined;
}

/** The collector signs verdicts for this long. */
export const VERDICT_TTL_MS = 10 * 60_000;

/** A burst, then a steady rate per second. */
export interface PaceRate {
  burst: number;
  perSecond: number;
}

export interface PaceConfig {
  /** Pages from clients that don't present as a browser, per address (default 30, then 1 a second). */
  documents: PaceRate;
  /** API calls on `require` routes, per page session (default 60, then 5 a second). */
  api: PaceRate;
  /** Not-found answers to clients that don't present as a browser, per address (default 20, then 1 every 2 s). */
  notFound: PaceRate;
}

export const DEFAULT_PACE: PaceConfig = {
  documents: { burst: 30, perSecond: 1 },
  api: { burst: 60, perSecond: 5 },
  notFound: { burst: 20, perSecond: 0.5 },
};

/** Seconds the script tag asks the browser to keep its verdict fresh on `require` sites (half the allowed age). */
export function freshSeconds(cfg: BlockConfig | null): number | undefined {
  return cfg?.require ? Math.max(5, Math.floor(cfg.maxAgeMs / 2000)) : undefined;
}

/** How long ago the collector issued a verified verdict. */
export function verdictAgeMs(v: { exp: number }, now = Date.now()): number {
  return now - (v.exp - VERDICT_TTL_MS);
}

/** Claims the collector sent back to a site's server (no token: they arrived over its authenticated channel). */
export function pushedVerdict(sid: string, site: string, claims: VerdictClaim[], now = Date.now(), vid?: string): Verdict {
  return withFlagged({ v: 1, sid, site, outcome: claims.length ? "review" : "insufficient_evidence", claims, exp: now + 60_000, ...(vid ? { vid } : {}) }, "server");
}

// ---------------------------------------------------------------------------------------------
// Decisions and the answers Reguard gives in the app's place
// ---------------------------------------------------------------------------------------------

/** Which limit a paced request went over. */
export type PaceKind = "document" | "api" | "notfound";

/** Why Reguard answered for the app (or, in a dry run, would have). */
export interface Decision {
  reason: BlockReason;
  /** True when this was only reported (block.dryRun): the app answered. */
  dryRun: boolean;
  /** The status Reguard answers (or would answer) with. */
  status: number;
  /** Retry-After, in seconds. */
  retryAfter: number;
  /** For reason "pace": which limit. */
  pace?: PaceKind;
  /** The claims behind it (empty for require and pace). */
  claims: VerdictClaim[];
  verdict: Verdict | null;
  /** The request path (decoded). */
  path: string;
  /** The visitor's address as resolved (see clientIp). */
  clientIp: string;
}

export const ANSWER_CODES: Record<BlockReason, string> = { flagged: "reguard.blocked", flagged_server: "reguard.blocked", require: "reguard.require", pace: "reguard.pace" };
export const RETRY_AFTER: Record<BlockReason, number> = { flagged: 120, flagged_server: 120, require: 5, pace: 2 };

const page = (title: string, text: string) =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title}</title></head><body><h1>${title}</h1><p>${text}</p></body></html>`;

export const BLOCK_HTML = page("Please slow down", "This browser looks like it is being driven by an automated tool. Try again in a few minutes.");
export const REQUIRE_HTML = page("Reload the page to continue", "This page needs its security check to run. Reload the page; if this keeps happening, allow scripts from this site.");
export const PACE_TEXT = "Too many requests. Slow down and try again in a moment.";

const MESSAGES: Record<BlockReason, string> = {
  flagged: "Too many automated requests from this browser. Try again in a few minutes.",
  flagged_server: "Too many automated requests from this browser. Try again in a few minutes.",
  require: "This request needs the page's security check. Reload the page and try again.",
  pace: PACE_TEXT,
};

/** The default answer for a decision: an HTML page for page loads, JSON with a stable `code` otherwise. */
export function defaultAnswer(reason: BlockReason, wantsHtml: boolean): { contentType: string; body: string } {
  if (wantsHtml) {
    if (reason === "pace") return { contentType: "text/plain; charset=utf-8", body: PACE_TEXT };
    return { contentType: "text/html; charset=utf-8", body: reason === "require" ? REQUIRE_HTML : BLOCK_HTML };
  }
  return { contentType: "application/json", body: JSON.stringify({ error: MESSAGES[reason], code: ANSWER_CODES[reason] }) };
}

/** A page load gets the short HTML page; anything else (API calls, assets) gets JSON. */
export function wantsPage(get: (name: string) => string | null | undefined): boolean {
  return get("sec-fetch-dest") === "document" || /text\/html/i.test(get("accept") ?? "");
}

/** Reguard's own paths (the script and its reports) are never blocked. */
export function isReguardPath(path: string): boolean {
  return path === "/_s" || path.startsWith("/_s/");
}

/** A CORS preflight: never carries cookies, so `require` can't judge it (and never needs to). */
export function isPreflight(method: string | undefined, get: (name: string) => string | null | undefined): boolean {
  return method === "OPTIONS" && !!get("access-control-request-method");
}

// ---------------------------------------------------------------------------------------------
// The script tag
// ---------------------------------------------------------------------------------------------

const escapeAttr = (v: string) => v.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

export interface TagSettings {
  site: string;
  collect: CollectSettings;
  /** block.require: seconds between refreshes while the page calls the site's API. */
  fresh?: number;
  cookieDomain?: string;
  prefix?: string;
}

/** The tag for a page: the site, data choices that differ from the defaults, freshness, cookie domain and a CSP nonce. */
export function renderScriptTag(t: TagSettings, nonce?: string): string {
  const attrs: Record<string, string> = { ...collectAttributes(t.collect) };
  if (t.fresh) attrs["data-fresh"] = String(t.fresh);
  if (t.cookieDomain) attrs["data-cookie-domain"] = t.cookieDomain;
  if (nonce && /^[A-Za-z0-9+/=_-]{1,200}$/.test(nonce)) attrs.nonce = nonce;
  const rest = Object.entries(attrs)
    .map(([k, v]) => ` ${k}="${escapeAttr(v)}"`)
    .join("");
  return `<script async src="${t.prefix ?? "/_s"}/sdk.js" data-site="${t.site.replace(/[^\w.-]/g, "")}"${rest}></script>`;
}

/**
 * The nonce a page's Content-Security-Policy allows scripts with ('nonce-…' in script-src, or in
 * default-src when there is no script-src); undefined when it doesn't use one.
 */
export function cspNonce(csp: string | undefined | null): string | undefined {
  if (!csp) return undefined;
  const directives = csp.split(";").map((d) => d.trim().split(/\s+/));
  const pick = (name: string) => directives.find((d) => d[0]?.toLowerCase() === name);
  const src = pick("script-src-elem") ?? pick("script-src") ?? pick("default-src");
  const m = src?.slice(1).map((t) => /^'nonce-([A-Za-z0-9+/=_-]+)'$/.exec(t)).find(Boolean);
  return m?.[1];
}
