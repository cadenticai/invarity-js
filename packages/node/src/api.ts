/**
 * The visitors API and webhooks (reguard 0.9). Runtime-neutral (fetch and WebCrypto): Node 20+,
 * Workers, Deno and Bun.
 *
 *   import { reguardApi, verifyWebhook } from "reguard";
 *
 *   const api = reguardApi();                          // REGUARD_KEY from the environment
 *   const v = await api.visitor(req.reguard.visitor);  // the id from the visitor's signed verdict
 *   if (v.caught) …
 *
 *   for (let after = null; ; ) {                       // poll instead of receiving webhooks
 *     const page = await api.events({ after });
 *     for (const e of page.events) handle(e);
 *     after = page.next;
 *     if (!page.hasMore) break;
 *   }
 *
 *   const event = await verifyWebhook(rawBody, req.headers["reguard-signature"]);  // REGUARD_WEBHOOK_SECRET
 */
import { type Label, parseSiteKey, type Stage, verifyWebhookSignature, WebhookSignatureError } from "@re-detect/shared";
import { collectorBase, envValue, visitorIdOf } from "./core.js";

export { WebhookSignatureError as ReguardWebhookError } from "@re-detect/shared";
export type { WebhookErrorCode as ReguardWebhookErrorCode } from "@re-detect/shared";

/** What matched when a caught visitor came back without its cookies. */
export type ReturnReason = "network_device" | "device_id";

export interface VisitorCatch {
  rule: string;
  label: Label;
  stage: Stage;
  at: string;
  page: string | null;
  evidence: Array<{ rule: string; observed: unknown }>;
}

/** A caught visitor's later session without its cookies. */
export interface VisitorReturn {
  visitor: string;
  reason: ReturnReason;
  at: string;
  /** Seconds since the caught visitor's last page load. */
  gapSeconds: number | null;
  /** It came back while its session cookie should still have been there: cleared or blocked. */
  cookieCleared: boolean;
  userAgent: string | null;
  page: string | null;
}

/** The caught visitor a visitor was recognized as. */
export interface VisitorLink {
  visitor: string;
  reason: ReturnReason;
  at: string;
  gapSeconds: number | null;
  cookieCleared: boolean;
}

/** What Reguard knows about a visitor. `caught: false` for clean visitors and unknown ids alike. */
export interface VisitorStatus {
  id: string;
  caught: boolean;
  kind: "browser" | "cookieless" | null;
  labels: Label[];
  stage: Stage | null;
  firstSeen: string | null;
  lastSeen: string | null;
  caughtAt: string | null;
  userAgent: string | null;
  firstPage: string | null;
  counts: { catches: number; blocked: number; wouldBlock: number; returns: number };
  catches: VisitorCatch[];
  returns: VisitorReturn[];
  linkedTo: VisitorLink[];
  /** The visitor on the dashboard. */
  url: string;
}

export type ReguardEventType = "visitor.caught" | "visitor.escalated" | "visitor.returned" | "ping";

export interface ReguardEvent {
  /** `evt_…`: unique; a delivery retried after a failure carries the same id. */
  id: string;
  type: ReguardEventType;
  /** Epoch seconds. */
  created: number;
  site: string;
  data: {
    visitor?: VisitorStatus;
    /** visitor.escalated: the stage before. */
    previousStage?: Stage | null;
    /** visitor.returned: the session that came back. */
    returned?: VisitorReturn;
    /** ping: the dashboard's test message. */
    message?: string;
  };
}

export interface EventsPage {
  /** Oldest first. */
  events: ReguardEvent[];
  /** Pass as `after` next time (null until there is an event). */
  next: string | null;
  /** More events are waiting: ask again now. */
  hasMore: boolean;
}

export class ReguardApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ReguardApiError";
  }
}

export interface ReguardApiOptions {
  /** Site key; default REGUARD_KEY. */
  key?: string;
  /** Default REGUARD_COLLECTOR, then https://api.reguard.site. */
  collector?: string;
  fetch?: typeof fetch;
  /** Per call (default 10000). */
  timeoutMs?: number;
}

export interface ReguardApi {
  /** A visitor by the id in its signed verdict (`req.reguard.visitor`). */
  visitor(id: string): Promise<VisitorStatus>;
  /** The event feed, oldest first, after `after` (an `evt_…` id). */
  events(options?: { after?: string | null; limit?: number; types?: readonly Exclude<ReguardEventType, "ping">[] }): Promise<EventsPage>;
}

export function reguardApi(options: ReguardApiOptions = {}): ReguardApi {
  const key = (options.key?.trim() || envValue("REGUARD_KEY"))?.trim();
  // A key passed in code is checked now; one from the environment when a call needs it, so a typo
  // there never stops the app from starting.
  if (options.key?.trim() && !parseSiteKey(options.key.trim())?.site) throw new TypeError("[reguard] reguardApi: key must be a site key (rgk.<site>.v<n>.…)");
  const base = collectorBase(options.collector || envValue("REGUARD_COLLECTOR"));
  const doFetch = options.fetch ?? fetch;
  const timeoutMs = options.timeoutMs ?? 10_000;
  async function get<T>(path: string): Promise<T> {
    if (!key) throw new ReguardApiError(0, "No site key: pass { key } or set REGUARD_KEY.");
    if (!parseSiteKey(key)?.site) throw new ReguardApiError(0, "REGUARD_KEY isn't a site key (rgk.<site>.v<n>.…).");
    let res: Response;
    try {
      res = await doFetch(`${base}${path}`, { headers: { authorization: `Bearer ${key}`, accept: "application/json" }, signal: AbortSignal.timeout(timeoutMs) });
    } catch (e) {
      throw new ReguardApiError(0, `Reguard's API can't be reached: ${(e as Error).message}`);
    }
    const parsed: unknown = await res.json().catch(() => null);
    const body = (parsed && typeof parsed === "object" ? parsed : {}) as T & { error?: string };
    if (!res.ok) throw new ReguardApiError(res.status, typeof body.error === "string" && body.error ? body.error : `Reguard's API answered ${res.status}`);
    return body;
  }
  return {
    async visitor(id) {
      if (!visitorIdOf(id)) throw new ReguardApiError(400, "Not a visitor id: they look like vis_ followed by 22 characters.");
      return (await get<{ visitor: VisitorStatus }>(`/v1/visitors/${id}`)).visitor;
    },
    events({ after, limit, types } = {}) {
      const q = new URLSearchParams();
      if (after) q.set("after", after);
      if (typeof limit === "number" && Number.isInteger(limit) && limit > 0) q.set("limit", String(limit));
      if (types?.length) q.set("type", types.join(","));
      const qs = q.toString();
      return get<EventsPage>(`/v1/events${qs ? `?${qs}` : ""}`);
    },
  };
}

/**
 * The event in a webhook delivery, once its signature checks out; throws a ReguardWebhookError
 * (`code`: missing_secret, missing_signature, malformed_signature, expired, bad_signature,
 * bad_payload) otherwise. Pass the raw request body exactly as received, the Reguard-Signature
 * header, and the endpoint's signing secret (default REGUARD_WEBHOOK_SECRET).
 */
export async function verifyWebhook(
  payload: string | Uint8Array | ArrayBuffer,
  signature: string | string[] | null | undefined,
  secret?: string,
  options: { tolerance?: number; now?: number } = {},
): Promise<ReguardEvent> {
  if (typeof payload !== "string" && !(payload instanceof Uint8Array) && !(payload instanceof ArrayBuffer)) {
    throw new TypeError(
      "[reguard] verifyWebhook needs the raw request body (a string or bytes), not parsed JSON: in Express, use express.raw({ type: \"application/json\" }) on this route.",
    );
  }
  const raw = payload instanceof ArrayBuffer ? new Uint8Array(payload) : payload;
  const header = Array.isArray(signature) ? signature[0] : signature;
  await verifyWebhookSignature(raw, header, secret || envValue("REGUARD_WEBHOOK_SECRET"), options);
  let event: ReguardEvent;
  try {
    event = JSON.parse(typeof raw === "string" ? raw : new TextDecoder().decode(raw)) as ReguardEvent;
  } catch {
    throw new WebhookSignatureError("bad_payload", "The body isn't JSON (a Slack or Discord URL gets messages, not events).");
  }
  if (!event || typeof event.id !== "string" || typeof event.type !== "string") throw new WebhookSignatureError("bad_payload", "The body isn't a Reguard event.");
  return event;
}
