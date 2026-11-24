// Runtime-neutral pieces (no node: imports), shared by the Node middleware and the Next.js helpers,
// which may run on the edge runtime.
import { cookieValue, type Label, SESSION_COOKIE, type Stage, VERDICT_COOKIE, type VerdictPayload, verifyVerdict } from "@re-detect/shared";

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

/** `block` for reguard() and reguardMiddleware(): true (any claim) or which labels, and the status (default 429). */
export type BlockOption = boolean | { labels?: Label[]; status?: number };

export function blockConfig(block: BlockOption | undefined): { labels?: Label[]; status: number } | null {
  if (!block) return null;
  const cfg = block === true ? {} : block;
  return { labels: cfg.labels, status: cfg.status ?? 429 };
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
