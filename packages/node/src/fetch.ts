/**
 * reguard/fetch: Reguard for fetch-style servers (Request in, Response out): Hono, Remix, SvelteKit,
 * Astro, Bun, Deno, Cloudflare Workers, Vercel and Netlify functions. Runtime-neutral (Web Crypto,
 * no node: imports).
 *
 *   import { reguardFetch } from "reguard/fetch";
 *   const rg = reguardFetch({ block: true });           // reads REGUARD_KEY
 *   export default { fetch: rg.wrap(app.fetch) };     // Workers, Bun, Deno, Hono
 *
 * `wrap(handler)` serves /_s/* (the script and its reports) from Reguard, answers blocked visitors,
 * runs your handler for everyone else and queues a summary of each response (sent through the
 * platform's `waitUntil` when it has one). Inside your handler, `rg.verdict(request)` is the
 * visitor's verdict. Add the script tag to your pages with `rg.scriptTag()`; it isn't added for you
 * here. Not available on these runtimes: `block.require` (it needs one long-lived process).
 */
import {
  Allowance,
  BENIGN_TOOL_FAMILIES,
  type CanonicalPath,
  type CollectOptions,
  canonicalPath,
  collectReport,
  cookieValue,
  describeExchange,
  detectPlatform,
  type ExchangeDescription,
  isApiLike,
  isPublicIp,
  isSourceMapPath,
  isSpeculativeHeaders,
  matchesBoth,
  matchesEither,
  normalizeIp,
  parseSiteKey,
  pathTraits,
  privateUrl,
  type Platform,
  type ResolvedAddress,
  requestKind,
  resolveClientAddress,
  SESSION_COOKIE,
  skipMatcher,
  toolOf,
  type VerdictClaim,
  watchworthy,
  addressKey,
  presentsAsBrowser,
  protectionMatcher,
} from "@re-detect/shared";
import {
  BLOCK_REASONS,
  type BlockBase,
  type BlockReason,
  checkBlock,
  checkBoolean,
  checkClientIp,
  checkCollect,
  checkCollector,
  checkCookieDomain,
  checkFunction,
  checkLogger,
  checkNumber,
  type ClientIpOption,
  type LoggerLike,
  ReguardConfigError,
} from "./config.js";
import {
  collectorBase,
  type Decision,
  defaultAnswer,
  envValue,
  isReguardPath,
  mergeVerdicts,
  type PaceKind,
  pushedVerdict,
  RETRY_AFTER,
  readVerdictFrom,
  renderScriptTag,
  type TagSettings,
  type Verdict,
  wantsPage,
} from "./core.js";
import { Health, makeLog } from "./health.js";

export type { Decision, Verdict, VerdictSource } from "./core.js";
export { type BlockReason, ReguardConfigError } from "./config.js";
export {
  type EventsPage,
  type ReguardApi,
  type ReguardApiOptions,
  type ReguardEvent,
  type ReguardEventType,
  type ReguardWebhookErrorCode,
  type ReturnReason,
  type VisitorCatch,
  type VisitorLink,
  type VisitorReturn,
  type VisitorStatus,
  ReguardApiError,
  ReguardWebhookError,
  reguardApi,
  verifyWebhook,
} from "./api.js";
import { type EventsPage, type ReguardApi, ReguardApiError, reguardApi, type VisitorStatus } from "./api.js";

export interface FetchBlockOptions extends Omit<BlockBase, "require" | "requireMaxAgeMs" | "requireGraceMs" | "requireGraceRequests" | "requireGracePages" | "requireRefreshRequests" | "requireRefreshMs"> {
  allowIf?: (request: Request) => boolean;
  /** Your own answer for a blocked request; Reguard's default (`defaultBlockAnswer`) when it throws. */
  respond?: (request: Request, decision: Decision) => Response | Promise<Response>;
  onBlock?: (decision: Decision, request: Request) => void;
}

export interface ReguardFetchOptions {
  key?: string;
  previousKey?: string;
  collector?: string;
  block?: boolean | FetchBlockOptions;
  sourceMaps?: "deny" | "allow";
  ignore?: readonly string[];
  collect?: CollectOptions;
  watchSessionless?: boolean;
  clientIp?: ClientIpOption<Request>;
  cookieDomain?: string;
  debug?: boolean;
  logger?: LoggerLike | false;
  timeoutMs?: number;
  flushIntervalMs?: number;
  /** The host, when the environment can't tell (Workers have no process.env): "workers", "vercel", "netlify". */
  platform?: Platform;
  fetch?: typeof fetch;
  onError?: (error: unknown) => void;
}

const OPTION_KEYS = [
  "key", "previousKey", "collector", "block", "sourceMaps", "ignore", "collect", "watchSessionless", "clientIp", "cookieDomain", "debug", "logger",
  "timeoutMs", "flushIntervalMs", "platform", "fetch", "onError",
];

type WaitUntil = (p: Promise<unknown>) => void;
type Handler<A extends unknown[]> = (request: Request, ...rest: A) => Response | Promise<Response>;

export interface ReguardFetch {
  readonly site: string | undefined;
  /**
   * Before your handler: a Response for /_s/*, source maps and blocked visitors; undefined for
   * everyone else (the verdict is then ready for `verdict(request)`).
   */
  handle(request: Request, ctx?: { waitUntil?: WaitUntil }): Promise<Response | undefined>;
  /**
   * After your handler: queue the summary of its response. Middleware that never sees the response
   * (Next.js) passes null: Reguard then reports only what it knows without one, its own decisions
   * and requests from clients that don't present as a browser.
   */
  record(request: Request, response: Response | null, ctx?: { waitUntil?: WaitUntil }): void;
  /** handle + your handler + record. The platform's waitUntil is found among the handler's arguments. */
  wrap<A extends unknown[]>(handler: Handler<A>): Handler<A>;
  /** The visitor's verdict for a request that went through handle (null: none). */
  verdict(request: Request): Promise<Verdict | null>;
  /** In a dry run, what Reguard would have done for this request (null: nothing). */
  decision(request: Request): Decision | null;
  scriptTag(options?: { nonce?: string }): string;
  flush(): Promise<void>;
  /** A visitor by the id in its verdict: see reguardApi(). */
  visitor(id: string): Promise<VisitorStatus>;
  /** The event feed, for polling instead of webhooks: see reguardApi(). */
  events(options?: Parameters<ReguardApi["events"]>[0]): Promise<EventsPage>;
}

const enc = new TextEncoder();
const keys = new Map<string, ReturnType<typeof crypto.subtle.importKey>>();
async function hmac(secret: string, text: string, length: number): Promise<string> {
  let k = keys.get(secret);
  if (!k) {
    k = crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    keys.set(secret, k);
  }
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", await k, enc.encode(text)));
  let s = "";
  for (const b of sig) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "").slice(0, length);
}

const NOT_FORWARDED = /^(?:connection|keep-alive|proxy-authenticate|proxy-authorization|te|trailer|transfer-encoding|upgrade|host|content-length|expect|accept-encoding|cookie|authorization|referer)$|^x-reguard-/;
const ADDRESS_HEADER =
  /^(?:x-forwarded-for|forwarded|x-real-ip|x-original-forwarded-for|x-envoy-external-address|x-nf-client-connection-ip|x-vercel-forwarded-for|x-vercel-proxied-for|fly-client-ip)$|client-?ip|connecting-ip|^cf-ip|^cf-(?:region|metro|postal|timezone)|^x-vercel-ip-|^cloudfront-viewer-|^x-appengine-(?:user-ip|city|country|region)/;
const STRIP_FROM_RESPONSE = new Set(["content-encoding", "content-length", "transfer-encoding", "connection", "keep-alive"]);

/** Reguard's default answer for a decision (HTML page for page loads, JSON with a `code` otherwise). */
export function defaultBlockAnswer(request: Request, decision: Decision): Response {
  const a = defaultAnswer(decision.reason, wantsPage((n) => request.headers.get(n)));
  return new Response(a.body, { status: decision.status, headers: { "content-type": a.contentType, "retry-after": String(decision.retryAfter), "cache-control": "no-store" } });
}

function findWaitUntil(args: unknown[]): WaitUntil | undefined {
  for (const a of args) {
    const w = (a as { waitUntil?: unknown } | null)?.waitUntil;
    if (typeof w === "function") return w.bind(a) as WaitUntil;
  }
  return undefined;
}

/** Reguard for fetch-style servers. Throws ReguardConfigError for an option it can't use. */
export function reguardFetch(options: ReguardFetchOptions = {}): ReguardFetch {
  if (options === null || typeof options !== "object") throw new ReguardConfigError("options", "invalid_type", "must be an object");
  for (const k of Object.keys(options))
    if ((options as Record<string, unknown>)[k] !== undefined && !OPTION_KEYS.includes(k))
      throw new ReguardConfigError(k, k === "forward" ? "removed_option" : "unknown_option", k === "forward" ? "was removed: use collect: { requests: false }" : "isn't an option");
  const block = checkBlock(options.block, "block", "fetch");
  const collect = checkCollect(options.collect);
  const clientIp = checkClientIp<Request>(options.clientIp);
  const cookieDomain = checkCookieDomain(options.cookieDomain);
  const timeoutMs = checkNumber(options.timeoutMs, "timeoutMs", 100, 120_000) ?? 10_000;
  const flushIntervalMs = checkNumber(options.flushIntervalMs, "flushIntervalMs", 10, 3_600_000) ?? 2_000;
  checkCollector(options.collector);
  checkFunction(options.fetch, "fetch");
  checkFunction(options.onError, "onError");
  const log = makeLog(checkLogger(options.logger), checkBoolean(options.debug, "debug") ?? /^(?:1|true|yes)$/i.test(envValue("REGUARD_DEBUG") ?? ""));
  // Protections ignore case (routers serve /API/x as /api/x); exemptions (block.allow) match exactly.
  const ignore = options.ignore?.length ? protectionMatcher(options.ignore as string[]) : undefined;
  const key = (options.key ?? envValue("REGUARD_KEY"))?.trim();
  const parsed = parseSiteKey(key);
  const doFetch = options.fetch ?? ((input: string | URL | Request, init?: RequestInit) => fetch(input, init));
  const onError = options.onError ?? (() => {});
  const verdicts = new WeakMap<Request, Promise<{ browser: Verdict | null; pushed: Verdict | null; merged: Verdict | null }>>();
  const decisions = new WeakMap<Request, Decision>();

  if (!parsed?.site) {
    log.once("no-key", "warn", "REGUARD_KEY is not set (or isn't an rgk.… key): passing every request through.");
    return {
      site: undefined,
      handle: async () => undefined,
      record: () => {},
      wrap: (h) => h,
      verdict: async () => null,
      decision: () => null,
      scriptTag: () => "",
      flush: async () => {},
      visitor: async () => {
        throw new ReguardApiError(0, "Reguard is off here: no valid REGUARD_KEY.");
      },
      events: async () => {
        throw new ReguardApiError(0, "Reguard is off here: no valid REGUARD_KEY.");
      },
    };
  }
  const site = parsed.site;
  const secrets = [parsed.secret];
  const prev = parseSiteKey((options.previousKey ?? envValue("REGUARD_KEY_PREVIOUS"))?.trim());
  if (prev?.site === site && prev.secret !== parsed.secret) secrets.push(prev.secret);
  const collector = collectorBase(options.collector ?? envValue("REGUARD_COLLECTOR"));
  const api = reguardApi({ key, collector, fetch: doFetch, timeoutMs });
  const platform = options.platform ?? detectPlatform(typeof process !== "undefined" ? process.env : undefined) ?? (typeof navigator !== "undefined" && navigator.userAgent === "Cloudflare-Workers" ? "workers" : null);
  const health = new Health(log);
  const allDry = !block || BLOCK_REASONS.every((r) => block.dryRun.has(r));
  const denyMaps = (options.sourceMaps ?? (allDry ? "allow" : "deny")) === "deny";
  const allowList = block?.allow.length ? skipMatcher(block.allow as string[]) : undefined;
  const skipped = protectionMatcher(collect.skip);
  const tagSettings: TagSettings = { site, collect, cookieDomain };
  const pace = block?.pace;
  const pages = pace ? new Allowance(pace.documents.burst, pace.documents.perSecond / 1000, 50_000) : undefined;

  const addressFor = (request: Request): ResolvedAddress => {
    const get = (n: string) => request.headers.get(n) ?? undefined;
    if (typeof clientIp === "function") {
      let ip: string | null = null;
      try {
        ip = normalizeIp(clientIp(request) ?? undefined);
      } catch (e) {
        log.once("clientIp-threw", "warn", `clientIp threw: ${(e as Error)?.message ?? e}`);
      }
      return ip ? { address: ip, internal: !isPublicIp(ip), via: "custom" } : { address: "", internal: false, via: "none" };
    }
    // No socket here: the platform's header, Cloudflare's, or X-Forwarded-For from the right.
    return resolveClientAddress({ peer: "", header: get }, clientIp, platform);
  };

  const readVerdict = async (cookie: string | null): Promise<Verdict | null> => {
    for (const s of secrets) {
      const v = await readVerdictFrom(s, site, cookie).catch(() => null);
      if (v) return v;
    }
    return null;
  };

  // Server-pushed claims and summaries, as in reguard(): batched, sent with waitUntil when there is one.
  const pushed = new Map<string, { claims: VerdictClaim[]; until: number; vid?: string }>();
  const queue: Record<string, unknown>[] = [];
  let inflight: Promise<void> | undefined;
  let lastFlush = 0;
  const flush = async (): Promise<void> => {
    while (queue.length && health.canSend()) {
      const events = queue.splice(0, 500);
      lastFlush = Date.now();
      try {
        const res = await doFetch(`${collector}/_s/v1/server`, {
          method: "POST",
          headers: { "content-type": "application/json", authorization: `Bearer ${key}` },
          body: JSON.stringify({ site, collect: collectReport(collect), events }),
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (res.status === 429) health.paused();
        else if (res.status === 401 || res.status === 403) health.rejected(res.status);
        else if (res.status >= 500) health.failing(`HTTP ${res.status}`);
        else if (res.ok) {
          health.ok();
          const f = ((await res.json().catch(() => null)) as { flagged?: { sessions?: Array<{ sid?: unknown; claims?: unknown; vid?: unknown }>; visitors?: Array<{ visitor?: unknown; claims?: unknown; vid?: unknown }> } } | null)?.flagged;
          const now = Date.now();
          const vidOf = (v: unknown) => (typeof v === "string" && /^vis_[\w-]{22}$/.test(v) ? v : undefined);
          for (const x of f?.sessions ?? []) if (typeof x.sid === "string" && Array.isArray(x.claims)) pushed.set(`s:${x.sid}`, { claims: x.claims as VerdictClaim[], until: now + 600_000, vid: vidOf(x.vid) });
          for (const x of f?.visitors ?? []) if (typeof x.visitor === "string" && Array.isArray(x.claims)) pushed.set(`v:${x.visitor}`, { claims: x.claims as VerdictClaim[], until: now + 600_000, vid: vidOf(x.vid) });
          if (pushed.size > 50_000) pushed.clear();
        }
        if (!res.ok) onError(new Error(`collector answered ${res.status} to /v1/server`));
      } catch (e) {
        health.failing((e as Error)?.name === "TimeoutError" ? `no answer within ${timeoutMs} ms` : String((e as Error)?.message ?? e));
        onError(e);
      }
    }
    if (!health.canSend()) queue.length = 0;
  };
  let lastUrgent = 0;
  /** Starts a flush when one is due; resolves when the flush under way (if any) is done. */
  const flushSoon = (now = false): Promise<void> | undefined => {
    if (queue.length && !inflight && (now || Date.now() - lastFlush >= flushIntervalMs || queue.length >= 100)) inflight = flush().finally(() => (inflight = undefined));
    return inflight;
  };

  const pushedFor = async (request: Request, verified: boolean): Promise<Verdict | null> => {
    if (!pushed.size) return null;
    const sid = cookieValue(request.headers.get("cookie"), SESSION_COOKIE);
    const a = addressFor(request);
    const now = Date.now();
    const claims: VerdictClaim[] = [];
    const k = [sid ? `s:${sid}` : ""];
    const get = (n: string) => request.headers.get(n) ?? undefined;
    const browser = presentsAsBrowser({ userAgent: get("user-agent") ?? "", acceptLanguage: get("accept-language"), accept: get("accept"), secFetchMode: get("sec-fetch-mode"), secFetchDest: get("sec-fetch-dest"), secChUa: get("sec-ch-ua") });
    // A person's browser runs the page and earns its own verdict: a claim about its address (a scanner on
    // the same office or carrier network) never applies to it, even before that verdict.
    if (collect.addresses !== "off" && !verified && !a.internal && !browser && a.address) k.push(`v:${await hmac(parsed.secret, `visitor:${addressKey(a.address) || a.address}`, 22)}`);
    let vid: string | undefined;
    for (const x of k) {
      const e = x ? pushed.get(x) : undefined;
      if (e && e.until > now) {
        claims.push(...e.claims);
        vid ??= e.vid;
      }
    }
    return claims.length ? pushedVerdict(sid ?? "", site, claims, now, vid) : null;
  };

  const proxy = async (request: Request, p: CanonicalPath): Promise<Response> => {
    const url = new URL(request.url);
    const headers = new Headers();
    request.headers.forEach((v, k) => {
      if (!NOT_FORWARDED.test(k) && !ADDRESS_HEADER.test(k)) headers.set(k, v);
    });
    const ref = request.headers.get("referer");
    if (ref) {
      try {
        const o = new URL(ref).origin;
        if (o !== "null") headers.set("referer", `${o}/`);
      } catch {
        /* dropped */
      }
    }
    const sid = cookieValue(request.headers.get("cookie"), SESSION_COOKIE);
    if (sid && /^[\w-]{1,64}$/.test(sid)) headers.set("cookie", `${SESSION_COOKIE}=${sid}`);
    headers.set("x-reguard-site", `${site}.${await hmac(parsed.secret, `prefix:${site}`, 16)}`);
    const a = addressFor(request);
    const value = collect.addresses === "off" || !a.address ? "-" : await hmac(parsed.secret, `visitor:${addressKey(a.address) || a.address}`, 22);
    headers.set("x-reguard-visitor", `${value}.${await hmac(parsed.secret, `visitor-header:${value}`, 16)}`);
    try {
      const init: RequestInit = { method: request.method, headers, redirect: "manual", signal: AbortSignal.timeout(timeoutMs) };
      // Reports are small: read whole, here, so a visitor who leaves mid-upload fails this request
      // and nothing else (streamed, the abort surfaced in the runtime as an uncaught error).
      if (request.method !== "GET" && request.method !== "HEAD" && request.body) init.body = await request.arrayBuffer();
      const r = await doFetch(`${collector}${p.decoded}${url.search}`, init);
      const out = new Headers();
      r.headers.forEach((v, k) => {
        if (!STRIP_FROM_RESPONSE.has(k) && k !== "set-cookie") out.set(k, v);
      });
      for (const c of r.headers.getSetCookie?.() ?? []) out.append("set-cookie", c);
      return new Response(request.method === "HEAD" ? null : r.body, { status: r.status, headers: out });
    } catch (e) {
      onError(e);
      log.once("proxy-failed", "warn", `couldn't pass /_s/* to Reguard (${(e as Error)?.message ?? e}): pages load without Reguard's script until it answers`);
      return new Response(null, { status: 502 });
    }
  };

  const decide = (request: Request, reason: BlockReason, p: CanonicalPath, verdict: Verdict | null, paceKind?: PaceKind): Decision => ({
    reason,
    dryRun: block!.dryRun.has(reason),
    status: reason === "pace" ? 429 : block!.status,
    retryAfter: RETRY_AFTER[reason],
    ...(paceKind ? { pace: paceKind } : {}),
    claims: reason === "pace" ? [] : (verdict?.claims ?? []),
    verdict,
    path: p.decoded,
    clientIp: addressFor(request).address,
  });

  const act = async (request: Request, d: Decision): Promise<Response | undefined> => {
    decisions.set(request, d);
    try {
      (block!.onBlock as FetchBlockOptions["onBlock"])?.(d, request);
    } catch (e) {
      log.once("onBlock-threw", "warn", `block.onBlock threw: ${(e as Error)?.message ?? e}`);
    }
    log.debug(`${d.dryRun ? "would block" : "blocked"} ${request.method} ${d.path}: ${d.reason}${d.pace ? ` (${d.pace})` : ""} from ${d.clientIp}`);
    if (d.dryRun) return undefined;
    const respond = block!.respond as FetchBlockOptions["respond"];
    if (respond) {
      try {
        const r = await respond(request, d);
        if (r instanceof Response) return r;
        log.once("respond-silent", "warn", "block.respond didn't return a Response: sent the default answer");
      } catch (e) {
        log.once("respond-threw", "error", `block.respond threw (${(e as Error)?.message ?? e}): sent the default answer instead`);
      }
    }
    return defaultBlockAnswer(request, d);
  };

  const handle = async (request: Request): Promise<Response | undefined> => {
    const p = canonicalPath(new URL(request.url).pathname);
    if (isReguardPath(p.decoded)) return proxy(request, p);
    if (denyMaps && isSourceMapPath(p)) return new Response(null, { status: 404, headers: { "cache-control": "no-store" } });
    const cookie = request.headers.get("cookie");
    const pending = (async () => {
      const browser = await readVerdict(cookie);
      const pushedV = await pushedFor(request, !!browser);
      return { browser, pushed: pushedV, merged: mergeVerdicts(browser, pushedV) };
    })();
    verdicts.set(request, pending);
    if (!block) return undefined;
    const allowed = (allowList ? matchesBoth(allowList, p) : false) || (() => {
      try {
        return (block.allowIf as FetchBlockOptions["allowIf"])?.(request) === true;
      } catch {
        return false;
      }
    })();
    if (allowed) return undefined;
    const get = (n: string) => request.headers.get(n) ?? undefined;
    // Pages from clients that don't present as a browser, per address (each instance counts on its own).
    const browser = presentsAsBrowser({ userAgent: get("user-agent") ?? "", acceptLanguage: get("accept-language"), accept: get("accept"), secFetchMode: get("sec-fetch-mode"), secFetchDest: get("sec-fetch-dest"), secChUa: get("sec-ch-ua") });
    if (pages && !browser && (request.method === "GET" || request.method === "HEAD") && requestKind(p.decoded) === "document" && !isSpeculativeHeaders(get)) {
      const tool = toolOf(get("user-agent"));
      const a = addressFor(request);
      if (!(tool && BENIGN_TOOL_FAMILIES.has(tool.family)) && a.address && !a.internal && !pages.take(addressKey(a.address) || a.address)) {
        const answered = await act(request, decide(request, "pace", p, null, "document"));
        if (answered) return answered;
      }
    }
    const v = await pending;
    const opt = { labels: block.labels, minStage: block.minStage };
    const reason: BlockReason | undefined = v.browser?.flagged(opt) ? "flagged" : v.pushed?.flagged(opt) ? "flagged_server" : undefined;
    if (reason) {
      const d = decide(request, reason, p, v.merged);
      // An enforced decision answers even after a dry-run one (pace); a second dry run keeps the first.
      if (!d.dryRun || !decisions.has(request)) return act(request, d);
    }
    return undefined;
  };

  const record = (request: Request, response: Response | null, ctx?: { waitUntil?: WaitUntil }) => {
    if (!collect.requests) return;
    // One task from describing the request to sending it, handed whole to the platform's waitUntil
    // (bound to its context: Workers refuse a detached ctx.waitUntil): hashing finishes after the
    // response has gone, and edge runtimes may stop a request's work then unless told to wait.
    const task = (async () => {
      try {
        const url = new URL(request.url);
        const p = canonicalPath(url.pathname);
        if (isReguardPath(p.decoded) || matchesEither(skipped, p) || (ignore && matchesEither(ignore, p))) return;
        const get = (n: string) => request.headers.get(n) ?? undefined;
        const sid = cookieValue(get("cookie"), SESSION_COOKIE);
        const decision = decisions.get(request);
        const target = `${url.pathname}${url.search}`;
        // A tool at work: a client that isn't a browser (a session lifted into a script, a scanner) or
        // asks for what only tools ask for.
        const toolLike = () =>
          watchworthy({ userAgent: get("user-agent") ?? "", acceptLanguage: get("accept-language"), accept: get("accept"), secFetchMode: get("sec-fetch-mode"), secChUa: get("sec-ch-ua"), secure: url.protocol === "https:" ? true : undefined, path: url.pathname, status: response?.status });
        const tool = toolLike();
        if (!decision) {
          if (!sid && (options.watchSessionless === false || collect.addresses === "off" || !tool)) return;
          // Without the answer (middleware), a browser's request adds little to what its page reports,
          // at one event a request; a tool's carrying a session is what only the server sees.
          if (sid && !response && !tool) return;
        }
        const a = addressFor(request);
        const hash = (s: string) => hmac(parsed.secret, s, 16);
        const contentType = response?.headers.get("content-type") ?? "";
        const responseBytes = Number(response?.headers.get("content-length") ?? 0) || 0;
        const requestBytes = Number(get("content-length") ?? 0) || 0;
        let exchange: ExchangeDescription | undefined;
        if (response && !isSpeculativeHeaders(get) && isApiLike(target, contentType, requestBytes)) {
          // describeExchange hashes synchronously and Web Crypto doesn't: one pass to learn what it
          // hashes, the hashes, then the real pass.
          const input = { method: request.method, url: target, requestContentType: get("content-type") ?? "", requestBody: "", requestBytes, status: response.status, responseContentType: contentType, responseBytes };
          const wanted = new Set<string>();
          describeExchange((s) => (wanted.add(s), ""), input);
          const memo = new Map(await Promise.all([...wanted].map(async (s) => [s, await hash(s)] as const)));
          const d = describeExchange((s) => memo.get(s) ?? "", input);
          if (collect.pages === "masked") exchange = d;
          else if (collect.pages === "hashed") exchange = { ...d, endpoint: `~${await hash(`endpoint:${d.endpoint}`)}` };
          else {
            const { item: _item, ...rest } = d;
            exchange = { ...rest, endpoint: "" };
          }
        }
        queue.push({
          ...(sid ? { sid } : {}),
          at: Date.now(),
          method: request.method,
          url: collect.pages === "masked" ? privateUrl(target) : "",
          ...(collect.pages !== "off" ? { item: await hash(`path:${url.pathname}`) } : {}),
          ...(collect.pages !== "masked" ? { traits: pathTraits(target, get("rsc") === "1") } : {}),
          ...(response ? { status: response.status } : {}),
          headers: Object.fromEntries(["rsc", "next-router-prefetch", "sec-purpose", "purpose"].flatMap((n) => (get(n) !== undefined ? [[n, get(n)!]] : []))),
          client: {
            ua: get("user-agent") ?? "",
            accept: get("accept") ?? "",
            acceptLanguage: get("accept-language") ?? "",
            secFetchMode: get("sec-fetch-mode"),
            secFetchSite: get("sec-fetch-site"),
            secFetchDest: get("sec-fetch-dest"),
            secChUa: get("sec-ch-ua"),
            hasCookie: !!get("cookie"),
            hasReferer: !!get("referer"),
            ...(url.protocol === "https:" ? { secure: true } : {}),
          },
          ...(!sid && a.address && collect.addresses !== "off" ? { visitor: await hmac(parsed.secret, `visitor:${addressKey(a.address) || a.address}`, 22) } : {}),
          ...(exchange ? { exchange } : {}),
          ...(decision?.pace ? { pace: decision.pace } : {}),
          ...(decision ? { decision: { reason: decision.reason, dryRun: decision.dryRun } } : {}),
          ...(a.internal ? { internal: true } : {}),
        });
        if (queue.length > 5_000) queue.splice(0, queue.length - 5_000);
        ensureTimer();
        // A decision, or a tool at work (a lifted session, a scanner): sent now, at most twice a second.
        const urgent = !!decision || (tool && Date.now() - lastUrgent >= 500);
        if (urgent) lastUrgent = Date.now();
        await flushSoon(urgent);
      } catch (e) {
        onError(e);
      }
    })();
    ctx?.waitUntil?.call(ctx, task);
  };

  // The flush timer starts with the first summary, never when reguardFetch() is called: Workers
  // refuse timers outside a request, and there summaries go out through waitUntil instead.
  let timer: unknown;
  const ensureTimer = () => {
    if (timer !== undefined || platform === "workers" || typeof setInterval !== "function") return;
    try {
      timer = setInterval(() => void flushSoon(true), flushIntervalMs);
      (timer as { unref?: () => void }).unref?.();
    } catch {
      timer = null; // a runtime without timers: summaries go out with requests
    }
  };

  return {
    site,
    handle: (request) => handle(request),
    record,
    wrap<A extends unknown[]>(handler: Handler<A>): Handler<A> {
      return async (request: Request, ...rest: A) => {
        const waitUntil = findWaitUntil(rest);
        const early = await handle(request);
        if (early) {
          record(request, early, { waitUntil });
          return early;
        }
        const res = await handler(request, ...rest);
        record(request, res, { waitUntil });
        return res;
      };
    },
    verdict: async (request) => (await verdicts.get(request))?.merged ?? mergeVerdicts(await readVerdict(request.headers.get("cookie")), null),
    decision: (request) => {
      const d = decisions.get(request);
      return d?.dryRun ? d : null;
    },
    scriptTag: (opts) => renderScriptTag(tagSettings, opts?.nonce),
    flush: async () => {
      await inflight;
      await flush();
    },
    visitor: (id) => api.visitor(id),
    events: (q) => api.events(q),
  };
}
