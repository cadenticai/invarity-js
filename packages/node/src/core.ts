// Runtime-neutral pieces (no node: imports), shared by the Node middleware and the Next.js helpers,
// which may run on the edge runtime.
import { cookieValue, type Label, SESSION_COOKIE, type Stage, VERDICT_COOKIE, type VerdictClaim, type VerdictPayload, verifyVerdict } from "@re-detect/shared";

export interface Verdict extends VerdictPayload {
  /**
   * Whether the investigation meets a claim for one of `labels` (default: any) at `minStage` or
   * above (default "candidate", i.e. including shadow claims not yet validated to a precision floor).
   */
  flagged(options?: { labels?: Label[]; minStage?: Stage }): boolean;
}

export const STAGE_RANK: Record<Stage, number> = { candidate: 0, alert: 1, enforce: 2 };

export function withFlagged(p: VerdictPayload): Verdict {
  return {
    ...p,
    flagged({ labels, minStage = "candidate" } = {}) {
      return p.claims.some((c) => STAGE_RANK[c.stage] >= STAGE_RANK[minStage] && (!labels || labels.includes(c.label)));
    },
  };
}

/** Verify the visitor's verdict from a Cookie header. Null when absent, forged, expired or another session's. */
export async function readVerdictFrom(secret: string, site: string, cookieHeader: string | null | undefined): Promise<Verdict | null> {
  const token = cookieValue(cookieHeader, VERDICT_COOKIE);
  if (!token) return null;
  const p = await verifyVerdict(secret, token, { site, sid: cookieValue(cookieHeader, SESSION_COOKIE) });
  return p ? withFlagged(p) : null;
}

export const DEFAULT_COLLECTOR = "https://api.reguard.site";

/** The collector's base URL without a trailing slash or `/_s`. */
export function collectorBase(collector: string | undefined): string {
  return (collector ?? DEFAULT_COLLECTOR).replace(/\/+$/, "").replace(/\/_s$/, "");
}

export function envValue(name: string): string | undefined {
  return typeof process !== "undefined" && process.env ? process.env[name] : undefined;
}

/** The collector signs verdicts for this long (its beacon reply). */
export const VERDICT_TTL_MS = 10 * 60_000;

/** `block` for reguard() and reguardMiddleware(): true (any claim) or which labels, and the status (default 429). */
export type BlockOption =
  | boolean
  | {
      labels?: Label[];
      status?: number;
      /** Least stage that blocks (default "candidate", shadow claims included). */
      minStage?: Stage;
      /**
       * reguard() only. Routes that need a live Reguard script, e.g. ["/api/*"]: a request there
       * without a fresh verdict (script blocked, cookies dropped, a lifted or stale verdict, a client
       * that never ran the page) is answered like a flagged one. A page's own first calls can come
       * before its script reports, so each tagged page a visitor is served opens a short grace.
       * Leave out routes your integrations call with API keys.
       */
      require?: string[];
      /** How old a verdict may be on `require` routes (default 60 s; open pages refresh it every few seconds). */
      requireMaxAgeMs?: number;
      /** Grace after each tagged page (default 15 s) and calls allowed in it (default 30). */
      requireGraceMs?: number;
      requireGraceRequests?: number;
      /**
       * Pages in a row a visitor may load without its script ever reporting before pages stop
       * opening a grace (default 3): a browser that blocks the script can't ride page loads forever.
       */
      requireGracePages?: number;
      /**
       * Calls a `require` route still answers for a verified verdict that has aged past
       * `requireMaxAgeMs` (an open page coming back from idle fires its calls at once while its
       * script refreshes): once per verdict, this many calls (default 30, a page's first burst)
       * within this long (default 10 s). A lifted cookie gets these once.
       */
      requireRefreshRequests?: number;
      requireRefreshMs?: number;
      /**
       * Slow down whoever goes faster than a person (default on; `false` turns it off), each limit a
       * burst then a steady rate:
       * - pages and not-found answers, per address, for clients that don't present as a browser
       *   (browsers send Sec-Fetch headers; site copiers, crawlers, fuzzers and scripts don't), so
       *   people sharing an office or carrier address are never slowed;
       * - API calls on `require` routes, per page session.
       * Over a limit, the request gets 429 with a short Retry-After (not the block page), and Reguard
       * hears about it at once. Raise `api` for apps that poll a lot. Search engine crawlers and uptime
       * monitors are not paced. On the edge (Next.js middleware) each instance keeps its own count.
       */
      pace?: false | Partial<PaceConfig>;
    };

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

export interface BlockConfig {
  labels?: Label[];
  status: number;
  minStage: Stage;
  require?: string[];
  maxAgeMs: number;
  graceMs: number;
  graceRequests: number;
  gracePages: number;
  refreshRequests: number;
  refreshMs: number;
  pace: PaceConfig | null;
}

export function blockConfig(block: BlockOption | undefined): BlockConfig | null {
  if (!block) return null;
  const cfg = block === true ? {} : block;
  return {
    labels: cfg.labels,
    status: cfg.status ?? 429,
    minStage: cfg.minStage ?? "candidate",
    require: cfg.require?.length ? cfg.require : undefined,
    maxAgeMs: cfg.requireMaxAgeMs ?? 60_000,
    graceMs: cfg.requireGraceMs ?? 15_000,
    graceRequests: cfg.requireGraceRequests ?? 30,
    gracePages: cfg.requireGracePages ?? 3,
    refreshRequests: cfg.requireRefreshRequests ?? 30,
    refreshMs: cfg.requireRefreshMs ?? 10_000,
    pace: cfg.pace === false ? null : { ...DEFAULT_PACE, ...(cfg.pace ?? {}) },
  };
}

/** Seconds the script tag asks the browser to keep its verdict fresh on `require` sites (half the allowed age). */
export function freshSeconds(cfg: BlockConfig | null): number | undefined {
  return cfg?.require ? Math.max(5, Math.floor(cfg.maxAgeMs / 2000)) : undefined;
}

/** Retry-After for a request slowed down by pace, in seconds. */
export const PACE_RETRY_AFTER = "2";

export const PACE_JSON = JSON.stringify({ error: "Too many requests. Slow down and try again in a moment." });


/** How long ago the collector issued a verified verdict. */
export function verdictAgeMs(v: { exp: number }, now = Date.now()): number {
  return now - (v.exp - VERDICT_TTL_MS);
}

/** Claims the collector sent back to a site's server (no token: they arrived over its authenticated channel). */
export function pushedVerdict(sid: string, site: string, claims: VerdictClaim[]): Verdict {
  return withFlagged({ v: 1, sid, site, outcome: claims.length ? "review" : "insufficient_evidence", claims, exp: Date.now() + 60_000 });
}

/** Retry-After for blocked visitors, in seconds. */
export const BLOCK_RETRY_AFTER = "120";

export const BLOCK_HTML =
  '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Please slow down</title></head>' +
  "<body><h1>Please slow down</h1><p>This browser looks like it is being driven by an automated tool. Try again in a few minutes.</p></body></html>";

export const BLOCK_JSON = JSON.stringify({ error: "Too many automated requests from this browser. Try again in a few minutes." });

/** A page load gets the short HTML page; anything else (API calls, assets) gets JSON. */
export function wantsPage(get: (name: string) => string | null | undefined): boolean {
  return get("sec-fetch-dest") === "document" || /text\/html/i.test(get("accept") ?? "");
}

/** Reguard's own paths (the script and its reports) are never blocked. */
export function isReguardPath(path: string): boolean {
  return path === "/_s" || path.startsWith("/_s/");
}
