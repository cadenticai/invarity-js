/**
 * reguard: Reguard for a site's own server (Node 20+).
 *
 *   import reguard from "reguard";
 *   app.use(reguard());              // reads REGUARD_KEY; that is the whole setup
 *
 * reguard() does four things:
 * 1. Serves /_s/* (the browser script and its reports) by passing it to Reguard, so the script is
 *    first-party on your domain. Only Reguard's own `_s` cookie is passed on, never yours.
 * 2. Adds the script tag to your HTML pages (right after <head>), unless a page already has it.
 * 3. Puts the visitor's verified verdict on `req.reguard` (null when there is none). With `block`
 *    it also answers flagged visitors for you (or, with `block.dryRun`, reports what it would do).
 * 4. Sends Reguard short summaries of the requests you serve: keyed hashes and coarse shapes, never
 *    values, so it can see scraping and probing across a visit.
 *
 * Options are checked when reguard() is called: a mistake throws a ReguardConfigError at startup
 * instead of quietly switching protection off. With no key configured it passes everything through
 * (local development). It never throws into your request handling and never delays a response:
 * summaries are queued and sent after the response has finished.
 *
 * `createReDetect()` is the lower-level API (explicit site, key and collector; separate pieces).
 */
import { createHash, createHmac } from "node:crypto";
import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from "node:http";
import { Readable } from "node:stream";
import { brotliCompressSync, constants as zlibConstants, gzipSync } from "node:zlib";
import { pipeline } from "node:stream/promises";
import {
  Allowance,
  BENIGN_TOOL_FAMILIES,
  type CanonicalPath,
  type CollectOptions,
  type CollectSettings,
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
  type PagesMode,
  parseSiteKey,
  type PathTraits,
  pathTraits,
  privateUrl,
  type ResolvedAddress,
  requestKind,
  resolveClientAddress,
  resolveCollect,
  SESSION_COOKIE,
  skipMatcher,
  protectionMatcher,
  presentsAsBrowser,
  addressKey,
  toolOf,
  type VerdictClaim,
  watchworthy,
} from "@re-detect/shared";
import { BLOCK_REASONS, type BlockBase, type BlockConfig, type BlockReason, type CheckedOptions, type ClientIpOption, checkOptions, type LoggerLike, ReguardConfigError } from "./config.js";
import {
  collectorBase,
  type Decision,
  defaultAnswer,
  envValue,
  freshSeconds,
  isPreflight,
  isReguardPath,
  looksCurrent,
  mergeVerdicts,
  type PaceKind,
  pushedVerdict,
  RETRY_AFTER,
  readVerdictFrom,
  renderScriptTag,
  cspNonce,
  type TagSettings,
  type Verdict,
  verdictAgeMs,
  wantsPage,
} from "./core.js";
import { Health, type HealthState, type Log, makeLog } from "./health.js";

export type { AddressesMode, ClientIpMode, CollectOptions, Label, PagesMode, Stage, VerdictClaim } from "@re-detect/shared";
export type { Decision, PaceConfig, PaceKind, PaceRate, Verdict, VerdictSource } from "./core.js";
export { type BlockReason, type ConfigErrorCode, type LoggerLike, ReguardConfigError } from "./config.js";
import { type EventsPage, type ReguardApi, ReguardApiError, reguardApi, type VisitorStatus } from "./api.js";
export type { HealthState } from "./health.js";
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
export { formatSiteKey, parseSiteKey, type ParsedSiteKey } from "@re-detect/shared";

declare global {
  // Express (and anything built on it) sees Reguard's results on its Request type.
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      reguard?: Verdict | null;
      reguardDecision?: Decision | null;
      reDetect?: Verdict | null;
    }
  }
}

// ---------------------------------------------------------------------------------------------
// reguard(): the one-line middleware
// ---------------------------------------------------------------------------------------------

export type ReguardRequest = IncomingMessage & {
  originalUrl?: string;
  body?: unknown;
  /** The visitor's verified verdict (null: none). Set on every request. */
  reguard?: Verdict | null;
  /** In a dry run, what Reguard would have done (null: nothing). */
  reguardDecision?: Decision | null;
  /** Alias of `reguard`, for code written against 0.3. */
  reDetect?: Verdict | null;
  /** Express: the address it resolved with `trust proxy`. */
  ip?: string;
  app?: { get?(name: string): unknown };
};

export interface BlockOptions extends BlockBase {
  /** Never block, pace or require these requests (after `allow`), e.g. `(req) => req.headers["x-internal"] === token`. */
  allowIf?: (req: ReguardRequest) => boolean;
  /**
   * Answer a blocked request yourself (a page in your design, JSON your API clients expect). If it
   * throws or doesn't answer, Reguard sends its default answer (`defaultBlockResponse`).
   */
  respond?: (req: ReguardRequest, res: ServerResponse, decision: Decision) => void | Promise<void>;
  /** Called for every block, and in a dry run for every block that would have happened. */
  onBlock?: (decision: Decision, req: ReguardRequest) => void;
}

export type BlockOption = boolean | BlockOptions;

export interface ReguardOptions {
  /** Your site key (`rgk.…`, from the dashboard). Default: process.env.REGUARD_KEY. */
  key?: string;
  /**
   * The key you rotated away from, while visitors still hold verdicts signed with it (up to 10
   * minutes). Default: process.env.REGUARD_KEY_PREVIOUS.
   */
  previousKey?: string;
  /** Where Reguard answers. Default: process.env.REGUARD_COLLECTOR or https://api.reguard.site. */
  collector?: string;
  /** Add the script tag to HTML pages. Default true (add it yourself with `scriptTag()` when false). */
  inject?: boolean;
  /**
   * Answer flagged visitors for you. Default false: you decide, with `req.reguard`. `true` blocks a
   * visitor with any claim, and paces clients faster than a person. See BlockOptions for labels,
   * minStage, dryRun, allow, require, pace, respond and onBlock.
   */
  block?: BlockOption;
  /**
   * Source maps (`*.map`): "deny" answers 404 and drops SourceMap headers, so your original source
   * never leaves your server; requests for them are still reported. Default "deny" while `block`
   * enforces anything, else "allow". Keep maps for your error tracker by uploading them to it privately.
   */
  sourceMaps?: "deny" | "allow";
  /** Paths never summarized (e.g. ["/healthz"]). */
  ignore?: readonly string[];
  /** Requests never summarized, decided per request. */
  ignoreIf?: (req: ReguardRequest) => boolean;
  /**
   * What Reguard receives, from your server and from the browser (the tag carries the same choices):
   * `pages` ("masked", "hashed", "off"), `addresses` ("hashed", "off"), `behavior`, `requests`
   * (false stops request summaries) and `skip` (pages Reguard never runs on, e.g. ["/account/*"]).
   */
  collect?: CollectOptions;
  /**
   * Summarize cookieless requests worth watching (scanners, crawlers, site copiers, scripts, scanner
   * paths, source maps, not-found answers). Default true. Addresses are sent only as a keyed hash.
   */
  watchSessionless?: boolean;
  /**
   * How to find the visitor's address behind your proxies. Default "auto": Express's `req.ip` when
   * `trust proxy` is set, your host's header on Fly, Vercel, Railway, Netlify and App Engine,
   * cf-connecting-ip behind Cloudflare, else X-Forwarded-For read from the right. Or "socket",
   * `{ header: "x-real-ip" }`, `{ hops: 2 }`, `{ proxies: ["35.191.0.0/16"] }` or a function.
   */
  clientIp?: ClientIpOption<ReguardRequest>;
  /**
   * A parent domain (e.g. "example.com") for Reguard's cookies, so verdicts earned on www.example.com
   * reach api.example.com (send credentials with those API calls).
   */
  cookieDomain?: string;
  /** Log the resolved setup at startup and each decision. Default: process.env.REGUARD_DEBUG = "1". */
  debug?: boolean;
  /** Where Reguard logs (default console; false for silence). */
  logger?: LoggerLike | false;
  /** Limit for each call to Reguard (summaries, /_s/*). Default 10 000 ms. */
  timeoutMs?: number;
  /** Advanced: custom fetch, error hook, summary flush interval. */
  fetch?: typeof fetch;
  onError?: (error: unknown) => void;
  flushIntervalMs?: number;
}

type Next = (err?: unknown) => void;

export interface ReguardStatus {
  /** False when no key is configured (everything passes through). */
  enabled: boolean;
  site?: string;
  /** A short fingerprint of the key (the dashboard shows the same one), never the key. */
  keyFingerprint?: string;
  /** What the last summaries to Reguard saw. */
  collector: HealthState | "off";
  since: number;
  lastError?: string;
  /** require routes aren't enforced right now (Reguard unreachable, key rejected, plan paused). */
  failOpen: boolean;
  queued: number;
  blocking: "off" | "on" | "dry run" | "partial dry run";
}

export interface ReguardMiddleware {
  (req: IncomingMessage, res: ServerResponse, next: Next): void;
  /** The site id read from the key (undefined when no key is configured). */
  readonly site: string | undefined;
  /** The script tag for this site, for pages that don't get it added (`inject: false`, a CSP nonce). */
  scriptTag(options?: { nonce?: string }): string;
  /** For health endpoints: whether Reguard is on and reachable. */
  status(): ReguardStatus;
  /** Send queued summaries now. */
  flush(): Promise<void>;
  /** Stop the summary timer and send what's queued (e.g. on shutdown). */
  close(): Promise<void>;
  /** A visitor by the id in its verdict (`req.reguard.visitor`): see reguardApi(). */
  visitor(id: string): Promise<VisitorStatus>;
  /** The event feed, for polling instead of webhooks: see reguardApi(). */
  events(options?: Parameters<ReguardApi["events"]>[0]): Promise<EventsPage>;
}

const PREFIX = "/_s";
// Never passed to Reguard: connection-level headers, and the visitor's credentials for your site.
const NOT_FORWARDED = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
  "expect",
  "accept-encoding",
  "cookie",
  "authorization",
]);
const STRIP_FROM_RESPONSE = new Set(["content-encoding", "content-length", "transfer-encoding", "connection", "keep-alive", "set-cookie"]);
/**
 * Headers that carry the visitor's address or where it is (set by proxies, CDNs and hosts in front of
 * your server): never passed to Reguard. The address goes as a keyed hash (x-reguard-visitor), or
 * not at all with `collect.addresses: "off"`.
 */
const ADDRESS_HEADER =
  /^(?:x-forwarded-for|forwarded|x-real-ip|x-original-forwarded-for|x-envoy-external-address|x-nf-client-connection-ip|x-vercel-forwarded-for|x-vercel-proxied-for|fly-client-ip)$|client-?ip|connecting-ip|^cf-ip|^cf-(?:region|metro|postal|timezone)|^x-vercel-ip-|^cloudfront-viewer-|^x-appengine-(?:user-ip|city|country|region)/;
const SCAN_LIMIT = 64 * 1024;

/**
 * Keyed hash of the visitor's address (never the address itself): groups cookieless visits. An IPv6
 * address counts by its /64, which its owner can rotate through freely.
 */
function visitorHash(secret: string, address: string): string {
  return createHmac("sha256", secret).update(`visitor:${addressKey(address) || address}`).digest("base64url").slice(0, 22);
}

/** The headers that say whether a request presents as a person's browser (see presentsAsBrowser). */
function browserHeaders(h: IncomingHttpHeaders) {
  const get = (n: string) => header(h, n);
  return { userAgent: get("user-agent") ?? "", acceptLanguage: get("accept-language"), accept: get("accept"), secFetchMode: get("sec-fetch-mode"), secFetchDest: get("sec-fetch-dest"), secChUa: get("sec-ch-ua") };
}

/** The browser script, compressed once per release (keyed by its ETag), for servers that don't compress. */
const compressedScripts = new Map<string, { br: Buffer; gzip: Buffer }>();
function compressedScript(etag: string, body: Buffer): { br: Buffer; gzip: Buffer } {
  let c = compressedScripts.get(etag);
  if (!c) {
    c = { br: brotliCompressSync(body, { params: { [zlibConstants.BROTLI_PARAM_QUALITY]: 10, [zlibConstants.BROTLI_PARAM_MODE]: zlibConstants.BROTLI_MODE_TEXT } }), gzip: gzipSync(body, { level: 9 }) };
    if (compressedScripts.size >= 8) compressedScripts.clear();
    compressedScripts.set(etag, c);
  }
  return c;
}

/** Reads a request body (reports are small) inside the caller's error handling: an aborted upload throws there. */
async function readBody(req: IncomingMessage, limit = 1_048_576): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > limit) throw new Error("request body over 1 MiB");
    chunks.push(c as Buffer);
  }
  return Buffer.concat(chunks);
}

/** A short public fingerprint of a key's secret: safe to log and to compare with the dashboard. */
export function keyFingerprint(secret: string): string {
  return createHash("sha256").update(`reguard-key:${secret}`).digest("base64url").slice(0, 8);
}

/**
 * `x-reguard-visitor`: the visitor's keyed hash ("-" when the site keeps addresses to itself),
 * signed with the site's key so nothing else (a header a visitor sends, a forged request) can
 * stand in for it. With it, Reguard never uses the connecting address, which is your server's.
 */
function visitorHeader(secret: string, address: string | undefined, addresses: CollectSettings["addresses"]): string {
  const value = addresses === "off" || !address ? "-" : visitorHash(secret, address);
  return `${value}.${createHmac("sha256", secret).update(`visitor-header:${value}`).digest("base64url").slice(0, 16)}`;
}

/** The address Reguard keys a request by: resolved (see `clientIp`) when the middleware set it up, else the peer. */
const ADDRESS = new WeakMap<IncomingMessage, ResolvedAddress>();
function addressOf(req: IncomingMessage): ResolvedAddress {
  return ADDRESS.get(req) ?? resolveClientAddress({ peer: req.socket?.remoteAddress ?? "", header: (n) => header(req.headers, n) }, "socket");
}

/** A Referer cut to its origin: the page's own address never leaves your server. */
function refererOrigin(v: string): string | undefined {
  try {
    const u = new URL(v);
    return u.origin === "null" ? undefined : `${u.origin}/`;
  } catch {
    return undefined;
  }
}

/** The request headers Reguard may see on /_s/*: no credentials, no address headers, no x-reguard-* from outside. */
function headersForReguard(req: IncomingMessage, secret: string, siteTag: string, collect: CollectSettings): Headers {
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    // ":" = HTTP/2 pseudo-headers; x-reguard-* are ours to set, never a visitor's.
    if (v === undefined || NOT_FORWARDED.has(k) || k.startsWith(":") || k.startsWith("x-reguard-") || k === "referer" || ADDRESS_HEADER.test(k)) continue;
    try {
      headers.set(k, Array.isArray(v) ? v.join(", ") : v);
    } catch {
      /* a header fetch can't carry (malformed value): leave it out rather than fail the request */
    }
  }
  const referer = header(req.headers, "referer");
  const origin = referer ? refererOrigin(referer) : undefined;
  if (origin) headers.set("referer", origin);
  // Reguard's own session cookie links the visit; nothing else of the visitor's leaves your server.
  const sid = cookieValue(header(req.headers, "cookie"), SESSION_COOKIE);
  if (sid && /^[\w-]{1,64}$/.test(sid)) headers.set("cookie", `${SESSION_COOKIE}=${sid}`);
  // Which site this is, signed with the site's key: lets Reguard attribute requests to its decoys.
  headers.set("x-reguard-site", siteTag);
  headers.set("x-reguard-visitor", visitorHeader(secret, addressOf(req).address, collect.addresses));
  return headers;
}

function siteTagOf(site: string, secret: string): string {
  return `${site}.${createHmac("sha256", secret).update(`prefix:${site}`).digest("base64url").slice(0, 16)}`;
}

/** Requests reguard() slowed down, so their summary says so (and goes out at once). */
const PACED = new WeakMap<IncomingMessage, PaceKind>();
/** What reguard() decided for a request (answered, or reported in a dry run), for its summary. */
const DECIDED = new WeakMap<IncomingMessage, Decision>();

/** Drop SourceMap / X-SourceMap from whatever the app sets on this response. */
function stripSourceMapHeaders(res: ServerResponse): void {
  const isMapHeader = (name: unknown) => typeof name === "string" && /^(?:x-)?sourcemap$/i.test(name);
  const setHeader = res.setHeader.bind(res);
  res.setHeader = ((name: string, value: number | string | readonly string[]) => (isMapHeader(name) ? res : setHeader(name, value))) as typeof res.setHeader;
  const writeHead = res.writeHead.bind(res) as (...a: unknown[]) => ServerResponse;
  (res as unknown as { writeHead: (...a: unknown[]) => ServerResponse }).writeHead = (...a: unknown[]) => {
    const h = a.find((x, i) => i > 0 && x && typeof x === "object" && !Array.isArray(x)) as Record<string, unknown> | undefined;
    if (h) for (const k of Object.keys(h)) if (isMapHeader(k)) delete h[k];
    for (const k of res.getHeaderNames()) if (isMapHeader(k)) res.removeHeader(k);
    return writeHead(...a);
  };
}

/** An exchange description for a site that keeps its addresses to itself: the endpoint as a keyed hash, or gone. */
function withoutEndpoint(d: ExchangeDescription, pages: PagesMode, hash: (s: string) => string): ExchangeDescription {
  if (pages === "masked") return d;
  if (pages === "hashed") return { ...d, endpoint: `~${hash(`endpoint:${d.endpoint}`)}` };
  const { item: _item, ...rest } = d;
  return { ...rest, endpoint: "" };
}

/**
 * Reguard's default answer for a decision: the status, a Retry-After, and a short HTML page for page
 * loads or JSON with a stable `code` ("reguard.blocked", "reguard.require", "reguard.pace").
 * Exported so a `block.respond` can fall back to it.
 */
export function defaultBlockResponse(req: IncomingMessage, res: ServerResponse, decision: Decision): void {
  const a = defaultAnswer(decision.reason, wantsPage((n) => header(req.headers, n)));
  res.statusCode = decision.status;
  res.setHeader("retry-after", String(decision.retryAfter));
  res.setHeader("cache-control", "no-store");
  res.setHeader("content-type", a.contentType);
  res.end(a.body);
}

const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** A key's shape for log lines, never its secret. */
function keyShape(key: string): string {
  const quoted = /^["'].*["']$/.test(key) ? " (it has quotes around it: remove them)" : "";
  return `"${key.slice(0, 4)}…", ${key.length} characters${quoted}`;
}

/** Express/Connect middleware: `app.use(reguard())`. Throws ReguardConfigError for an option it can't use. */
export function reguard(options: ReguardOptions = {}): ReguardMiddleware {
  const o = checkOptions<ReguardRequest>(options);
  const debugging = o.debug ?? /^(?:1|true|yes)$/i.test(envValue("REGUARD_DEBUG") ?? "");
  const log = makeLog(o.logger, debugging);
  const key = (o.key ?? envValue("REGUARD_KEY"))?.trim();
  const parsed = parseSiteKey(key);
  if (!parsed?.site) {
    const level = envValue("NODE_ENV") === "production" ? "error" : "warn";
    log.once(
      "no-key",
      level,
      !key
        ? "REGUARD_KEY is not set: passing every request through (no script, no verdicts, no blocking)."
        : parsed
          ? "this key has no site id (a key from before v0.4): use the rgk.… key from your dashboard. Passing every request through."
          : `REGUARD_KEY isn't a Reguard key (expected rgk.<site>.v<n>.<secret>; got ${keyShape(key)}). Passing every request through.`,
    );
    // Without a key nothing is read or decided, and a verdict an outer instance set (a test's own,
    // keyed middleware around the app's) stays as it is.
    const passthrough = ((req: ReguardRequest, _res: ServerResponse, next: Next) => {
      req.reguard ??= null;
      req.reguardDecision ??= null;
      req.reDetect ??= null;
      next();
    }) as ReguardMiddleware;
    Object.defineProperty(passthrough, "site", { value: undefined });
    passthrough.scriptTag = () => "";
    const since = Date.now(); // off since it started, not since each call
    passthrough.status = () => ({ enabled: false, collector: "off", since, failOpen: false, queued: 0, blocking: "off" });
    passthrough.flush = async () => {};
    passthrough.close = async () => {};
    const off = async () => {
      throw new ReguardApiError(0, "Reguard is off here: no valid REGUARD_KEY.");
    };
    passthrough.visitor = off;
    passthrough.events = off;
    return passthrough;
  }

  const site = parsed.site;
  const secrets = [parsed.secret];
  const previous = o.previousKey ?? envValue("REGUARD_KEY_PREVIOUS");
  if (previous?.trim()) {
    const prev = parseSiteKey(previous.trim());
    if (!prev?.site || prev.site !== site) {
      if (o.previousKey !== undefined) throw new ReguardConfigError("previousKey", "invalid_value", `must be an earlier rgk.${site}.… key for the same site`);
      log.once("bad-previous", "warn", `REGUARD_KEY_PREVIOUS isn't an earlier key for site ${site}: ignored.`);
    } else if (prev.secret !== parsed.secret) secrets.push(prev.secret);
  }
  const siteTag = siteTagOf(site, parsed.secret);
  const collector = collectorBase(o.collector ?? envValue("REGUARD_COLLECTOR"));
  const doFetch = o.fetch ?? fetch;
  const onError = o.onError ?? (() => {});
  const health = new Health(log);
  const platform = detectPlatform(typeof process !== "undefined" ? process.env : undefined);
  const blockCfg = o.block;
  const allDry = !blockCfg || BLOCK_REASONS.every((r) => blockCfg.dryRun.has(r));
  // Protections ignore case (routers like Express's serve /API/x as /api/x); exemptions match exactly.
  const skipped = protectionMatcher(o.collect.skip);
  const ignored = o.ignore.length ? protectionMatcher(o.ignore) : undefined;
  const required = blockCfg?.require ? protectionMatcher(blockCfg.require) : undefined;
  const allowList = blockCfg?.allow.length ? skipMatcher(blockCfg.allow) : undefined;
  const denyMaps = (o.sourceMaps ?? (allDry ? "allow" : "deny")) === "deny";
  const tagSettings: TagSettings = { site, collect: o.collect, fresh: freshSeconds(blockCfg), cookieDomain: o.cookieDomain };

  /** The visitor's address (see clientIp), worked out once per request. */
  const resolve = (req: ReguardRequest): ResolvedAddress => {
    const known = ADDRESS.get(req);
    if (known) return known;
    const peer = req.socket?.remoteAddress ?? "";
    const get = (n: string) => header(req.headers, n);
    let a: ResolvedAddress;
    if (typeof o.clientIp === "function") {
      let custom: string | null | undefined;
      try {
        custom = o.clientIp(req);
      } catch (e) {
        log.once("clientIp-threw", "warn", `clientIp threw (${errorText(e)}): using the connecting address`);
      }
      const ip = normalizeIp(custom ?? undefined);
      a = ip ? { address: ip, internal: !isPublicIp(ip), via: "custom" } : resolveClientAddress({ peer, header: get }, "socket");
    } else {
      // Express's `trust proxy: true` trusts every X-Forwarded-For entry, so req.ip is whatever the
      // client wrote: Reguard reads the chain itself then. A hop count or subnets resolve properly.
      const trust = req.app?.get?.("trust proxy") as unknown;
      if (trust === true) log.once("trust-proxy-true", "warn", "Express's trust proxy is true, so req.ip is whatever the client sends: Reguard reads the visitor's address itself. Set trust proxy to the number of proxies in front of you (e.g. app.set(\"trust proxy\", 1)).");
      const framework = trust && trust !== true ? req.ip : undefined;
      a = resolveClientAddress({ peer, header: get, framework }, o.clientIp, platform);
    }
    ADDRESS.set(req, a);
    return a;
  };

  // One address carrying many different browser sessions means a proxy's address is being read
  // instead of the visitors': pace and visitor flags would then hit everyone behind it.
  const crowd = new Map<string, { sids: Set<string>; since: number }>();
  let crowdWarned = false;
  const watchCrowd = (req: ReguardRequest, a: ResolvedAddress) => {
    if (crowdWarned || a.internal || !a.address) return;
    const sid = cookieValue(header(req.headers, "cookie"), SESSION_COOKIE);
    if (!sid) return;
    const now = Date.now();
    let c = crowd.get(a.address);
    if (!c || now - c.since > 10 * 60_000) {
      if (crowd.size > 10_000) crowd.clear();
      c = { sids: new Set(), since: now };
      crowd.set(a.address, c);
    }
    c.sids.add(sid);
    if (c.sids.size >= 200) {
      crowdWarned = true;
      log.warn(
        `200 different browser sessions came from one address (${a.address}, read from ${a.via}) within 10 minutes. Reguard is probably reading a proxy's address instead of your visitors': set clientIp (reguard.site/docs/production/#visitor-addresses).`,
      );
    }
  };

  const core = createReDetect(
    {
      site,
      siteKey: key!, // the whole rgk key: summaries authenticate with it, verdicts verify with its secret
      collector: `${collector}${PREFIX}`,
      watchSessionless: o.watchSessionless,
      collect: o.collect,
      fetch: doFetch,
      onError,
      flushIntervalMs: o.flushIntervalMs,
    },
    {
      health,
      log,
      timeoutMs: o.timeoutMs,
      address: resolve,
      ignored: (req, p) => (ignored ? matchesEither(ignored, p) : false) || safeIf(o.ignoreIf, req, "ignoreIf", log),
      decided: (req) => DECIDED.get(req),
    },
  );

  // Verdicts: the current key's secret, then the previous one's while visitors still hold its verdicts.
  let reads = 0;
  let badSignatures = 0;
  let readsSince = Date.now();
  const readVerdict = async (cookie: string | undefined): Promise<Verdict | null> => {
    for (const s of secrets) {
      const v = await readVerdictFrom(s, site, cookie).catch(() => null);
      if (v) return v;
    }
    if (cookie?.includes("_sv=")) {
      const now = Date.now();
      if (now - readsSince > 10 * 60_000) {
        reads = 0;
        badSignatures = 0;
        readsSince = now;
      }
      reads++;
      if (looksCurrent(site, cookie, now) && ++badSignatures >= 20 && badSignatures * 2 > reads)
        log.once(
          "bad-signatures",
          "error",
          "most visitors' verdicts carry a signature this key doesn't match: REGUARD_KEY is wrong for this site or was rotated. Set the current key; during a rotation, set the old one as previousKey (REGUARD_KEY_PREVIOUS).",
        );
    }
    return null;
  };

  // Pace: token buckets per address for clients that don't present as a browser (pages counted once
  // they're answered as HTML, so JSON APIs and server-side calls never count), and per page session
  // for `require` API calls; an address that runs out of not-found answers cools down.
  const pace = blockCfg?.pace ?? null;
  const rate = (r: { burst: number; perSecond: number }) => new Allowance(r.burst, r.perSecond / 1000, 50_000);
  const paceDocs = pace ? rate(pace.documents) : undefined;
  const paceApi = pace ? rate(pace.api) : undefined;
  const paceMisses = pace ? rate(pace.notFound) : undefined;
  const cooling = new Map<string, number>();
  const addressKey = (req: ReguardRequest) => `v:${visitorHash(parsed.secret, resolve(req).address)}`;
  /** Whether this request is over pace (and which limit), counting it if not. */
  const paceOf = (req: ReguardRequest, res: ServerResponse, p: CanonicalPath): PaceKind | undefined => {
    if (!pace || resolve(req).internal) return undefined;
    const get = (n: string) => header(req.headers, n);
    const now = Date.now();
    // A person's browser (fetch metadata, Accept-Language, client hints that match) is never paced by
    // address, so people behind one office or carrier address are never slowed; one added header isn't enough.
    const browser = presentsAsBrowser(browserHeaders(req.headers));
    const tool = browser ? undefined : toolOf(get("user-agent"));
    if (!browser && !(tool && BENIGN_TOOL_FAMILIES.has(tool.family))) {
      const key = addressKey(req);
      res.once("finish", () => {
        const st = res.statusCode;
        if ((st === 404 || st === 405 || st === 410) && !paceMisses!.take(key)) {
          cooling.set(key, Date.now() + 1000 / pace.notFound.perSecond);
          if (cooling.size > 50_000) for (const [k, until] of cooling) if (until < Date.now()) cooling.delete(k);
        }
      });
      if ((cooling.get(key) ?? 0) > now) return "notfound";
      if ((req.method === "GET" || req.method === "HEAD") && requestKind(p.decoded) === "document" && !isSpeculativeHeaders(get)) {
        if (!paceDocs!.has(key, now)) return "document";
        onHeaders(res, (status, contentType) => {
          if (/^\s*text\/html/i.test(contentType) && !(status >= 300 && status < 400) && status !== 204) paceDocs!.take(key);
        });
      }
    }
    if (required && matchesEither(required, p)) {
      const sid = cookieValue(get("cookie"), SESSION_COOKIE);
      if (!paceApi!.take(sid ? `s:${sid}` : addressKey(req), now)) return "api";
    }
    return undefined;
  };
  // Tagged pages served per visitor (keyed hash): a page's own first calls may beat its script's first
  // report. `pages` counts pages in a row with no verified verdict; a live script resets it.
  const grace = new Map<string, { at: number; left: number; pages: number }>();
  const visitorOf = (req: ReguardRequest) => (o.collect.addresses !== "off" ? visitorHash(parsed.secret, resolve(req).address) : undefined);
  // A verified verdict that aged past requireMaxAgeMs gets one short refresh grace (per verdict).
  const refresh = new Map<string, { until: number; left: number }>();

  // Dry runs: decisions are counted and logged once a minute, never per request.
  const dryCounts = new Map<BlockReason, number>();
  const dryTimer = setInterval(() => {
    if (!dryCounts.size) return;
    const parts = [...dryCounts].map(([r, n]) => `${r} ${n}`).join(", ");
    const n = [...dryCounts.values()].reduce((a, b) => a + b, 0);
    log.info(`dry run: would have answered ${n} request${n === 1 ? "" : "s"} in the last minute (${parts})`);
    dryCounts.clear();
  }, 60_000);
  dryTimer.unref?.();

  const decide = (req: ReguardRequest, reason: BlockReason, p: CanonicalPath, verdict: Verdict | null, paceKind?: PaceKind): Decision => ({
    reason,
    dryRun: blockCfg!.dryRun.has(reason),
    status: reason === "flagged" || reason === "flagged_server" ? blockCfg!.status : 429,
    retryAfter: RETRY_AFTER[reason],
    ...(paceKind ? { pace: paceKind } : {}),
    claims: reason === "flagged" || reason === "flagged_server" ? (verdict?.claims ?? []) : [],
    verdict,
    path: p.decoded,
    clientIp: resolve(req).address,
  });

  /** Reports a decision; answers for the app unless it's a dry run. True when Reguard answered. */
  const act = (req: ReguardRequest, res: ServerResponse, d: Decision): boolean => {
    DECIDED.set(req, d);
    if (d.reason === "pace" && d.pace) PACED.set(req, d.pace);
    try {
      (blockCfg!.onBlock as BlockOptions["onBlock"])?.(d, req);
    } catch (e) {
      log.once("onBlock-threw", "warn", `block.onBlock threw: ${errorText(e)}`);
    }
    log.debug(`${d.dryRun ? "would block" : "blocked"} ${req.method} ${d.path}: ${d.reason}${d.pace ? ` (${d.pace})` : ""} from ${d.clientIp}`);
    if (d.dryRun) {
      req.reguardDecision = d;
      dryCounts.set(d.reason, (dryCounts.get(d.reason) ?? 0) + 1);
      return false;
    }
    void answer(req, res, d);
    return true;
  };

  const answer = async (req: ReguardRequest, res: ServerResponse, d: Decision): Promise<void> => {
    const respond = blockCfg!.respond as BlockOptions["respond"];
    if (respond) {
      let threw = false;
      try {
        await respond(req, res, d);
      } catch (e) {
        threw = true;
        log.once("respond-threw", "error", `block.respond threw (${errorText(e)}): sent the default answer instead`);
      }
      if (res.writableEnded) return;
      if (res.headersSent) {
        res.end();
        return;
      }
      if (!threw) log.once("respond-silent", "warn", "block.respond didn't answer the request: sent the default answer");
    }
    defaultBlockResponse(req, res, d);
  };

  let proxyFailing = false;
  async function proxy(req: ReguardRequest, res: ServerResponse, p: CanonicalPath, target: string): Promise<void> {
    try {
      const q = target.indexOf("?");
      const url = `${p.decoded}${q === -1 ? "" : target.slice(q)}`;
      const headers = headersForReguard(req, parsed!.secret, siteTag, o.collect);
      const init: RequestInit = { method: req.method, headers, redirect: "manual", signal: AbortSignal.timeout(o.timeoutMs) };
      if (req.method !== "GET" && req.method !== "HEAD") {
        const consumed = req.readableEnded || (req as { _body?: boolean })._body === true;
        if (!consumed) init.body = new Uint8Array(await readBody(req));
        else if (req.body !== undefined) {
          // A body parser ran first: send what it parsed.
          const b = req.body;
          init.body = Buffer.isBuffer(b) ? new Uint8Array(b) : typeof b === "string" ? b : JSON.stringify(b);
        }
      }
      const r = await doFetch(`${collector}${url}`, init);
      if (proxyFailing) {
        proxyFailing = false;
        log.info("passing /_s/* to Reguard again");
      }
      res.statusCode = r.status;
      r.headers.forEach((v, k) => {
        if (!STRIP_FROM_RESPONSE.has(k)) res.setHeader(k, v);
      });
      const cookies = r.headers.getSetCookie?.() ?? [];
      if (cookies.length) res.setHeader("set-cookie", cookies);
      // The script, compressed for browsers that accept it (fetch hands it over decoded): once per release.
      const etag = r.headers.get("etag");
      const accepts = header(req.headers, "accept-encoding") ?? "";
      if (etag && r.ok && req.method === "GET" && /javascript/.test(r.headers.get("content-type") ?? "") && /\b(br|gzip)\b/.test(accepts)) {
        const c = compressedScript(etag, Buffer.from(await r.arrayBuffer()));
        const encoding = /\bbr\b/.test(accepts) ? "br" : "gzip";
        res.setHeader("content-encoding", encoding);
        res.setHeader("vary", "Accept-Encoding");
        res.end(c[encoding]);
        return;
      }
      if (r.body && req.method !== "HEAD") await pipeline(Readable.fromWeb(r.body as Parameters<typeof Readable.fromWeb>[0]), res);
      else res.end();
    } catch (e) {
      if ((e as { code?: string })?.code !== "ERR_STREAM_PREMATURE_CLOSE") {
        onError(e);
        if (!proxyFailing) {
          proxyFailing = true;
          log.warn(`couldn't pass /_s/* to Reguard (${errorText(e)}): pages load without Reguard's script until it answers`);
        }
      }
      if (!res.headersSent) {
        res.statusCode = 502;
        res.end();
      } else res.destroy();
    }
  }

  const exempt = (req: ReguardRequest, p: CanonicalPath): boolean => (allowList ? matchesBoth(allowList, p) : false) || safeIf(blockCfg?.allowIf as BlockOptions["allowIf"], req, "block.allowIf", log);

  const middleware = ((req: ReguardRequest, res: ServerResponse, next: Next): void => {
    const target = req.originalUrl ?? req.url ?? "/";
    const p = canonicalPath(target);
    req.reguard = null;
    req.reguardDecision = null;
    req.reDetect = null;
    const address = resolve(req); // before anything that signs the visitor's keyed hash (the /_s proxy, summaries)
    if (isReguardPath(p.decoded)) {
      void proxy(req, res, p, target);
      return;
    }
    watchCrowd(req, address);
    core.track(req, res);
    if (denyMaps) {
      if (isSourceMapPath(p)) {
        res.statusCode = 404;
        res.setHeader("cache-control", "no-store");
        res.end();
        return;
      }
      stripSourceMapHeaders(res);
    }
    const allowed = blockCfg ? exempt(req, p) : true;
    if (blockCfg && !allowed) {
      const paced = paceOf(req, res, p);
      if (paced && act(req, res, decide(req, "pace", p, null, paced))) return;
    }
    // Pages the site keeps out of Reguard get no tag (and no summaries: see track). Blocking still
    // applies there, from the verdict the visitor earned elsewhere: it reads a cookie, sends nothing.
    const injection = o.inject && !matchesEither(skipped, p) ? injectTag(req, res, tagSettings) : undefined;
    const cookie = header(req.headers, "cookie");
    readVerdict(cookie).then(
      (browser) => {
        const pushed = core.pushedFor(req, !!browser);
        const v = mergeVerdicts(browser, pushed);
        req.reguard = v;
        req.reDetect = v;
        // A dry-run decision earlier in this request (pace) never stops an enforced one here.
        if (blockCfg && !allowed) {
          const opt = { labels: blockCfg.labels, minStage: blockCfg.minStage };
          let reason: BlockReason | undefined = browser?.flagged(opt) ? "flagged" : pushed?.flagged(opt) ? "flagged_server" : undefined;
          const fresh = !!browser && verdictAgeMs(browser) <= blockCfg.maxAgeMs;
          if (required && fresh) {
            const g = grace.get(visitorOf(req) ?? "");
            if (g) g.pages = 0; // the script is alive on this visitor's pages
          }
          const get = (n: string) => header(req.headers, n);
          if (!reason && required && matchesEither(required, p) && !fresh && !isPreflight(req.method, get)) {
            if (health.failOpen) log.debug(`require not enforced for ${p.decoded}: Reguard is ${health.state}`);
            else {
              const now = Date.now();
              // A verified verdict that has aged (an open page back from idle; its script refreshes as
              // the page calls): a few calls, once per verdict. A lifted cookie gets these once.
              let r = browser ? refresh.get(`${browser.sid}:${browser.exp}`) : undefined;
              if (browser && !r) {
                r = { until: now + blockCfg.refreshMs, left: blockCfg.refreshRequests };
                refresh.set(`${browser.sid}:${browser.exp}`, r);
                if (refresh.size > 50_000) for (const [k, x] of refresh) if (x.until < now) refresh.delete(k);
              }
              if (r && now <= r.until && r.left > 0) r.left--;
              else {
                const k = visitorOf(req);
                const g = k ? grace.get(k) : undefined;
                if (g && now - g.at <= blockCfg.graceMs && g.left > 0) g.left--;
                else reason = "require";
              }
            }
          }
          if (reason) {
            const d = decide(req, reason, p, v);
            // One decision per request: an enforced one answers; a second dry run keeps the first.
            if (!d.dryRun || !req.reguardDecision) {
              if (!d.dryRun) injection?.cancel();
              if (act(req, res, d)) return;
            }
          }
          if (required && !matchesEither(required, p) && req.method !== "HEAD" && wantsPage(get)) {
            const k = visitorOf(req);
            // Only a page actually served (an HTML answer, which carries the tag) opens a grace and
            // counts as a page: a redirect loads no script, so it does neither.
            if (k)
              onHeaders(res, (status, contentType) => {
                if (!/^\s*text\/html/i.test(contentType) || (status >= 300 && status < 400) || status === 204) return;
                const g = grace.get(k) ?? { at: 0, left: 0, pages: 0 };
                g.pages = fresh ? 0 : g.pages + 1;
                g.at = Date.now();
                g.left = g.pages <= blockCfg.gracePages ? blockCfg.graceRequests : 0;
                grace.set(k, g);
                if (grace.size > 50_000) for (const [key, x] of grace) if (Date.now() - x.at > 10 * 60_000) grace.delete(key);
              });
          }
        }
        next();
      },
      () => {
        next();
      },
    );
  }) as ReguardMiddleware;

  const blocking: ReguardStatus["blocking"] = !blockCfg ? "off" : allDry ? "dry run" : blockCfg.dryRun.size ? "partial dry run" : "on";
  Object.defineProperty(middleware, "site", { value: site });
  const api = reguardApi({ key, collector, fetch: doFetch, timeoutMs: o.timeoutMs });
  middleware.visitor = (id) => api.visitor(id);
  middleware.events = (q) => api.events(q);
  middleware.scriptTag = (opts) => renderScriptTag(tagSettings, opts?.nonce);
  middleware.status = () => ({
    enabled: true,
    site,
    keyFingerprint: keyFingerprint(parsed.secret),
    collector: o.collect.requests ? health.state : "off",
    since: health.since,
    ...(health.lastError ? { lastError: health.lastError } : {}),
    failOpen: health.failOpen,
    queued: core.queued(),
    blocking,
  });
  middleware.flush = core.flush;
  middleware.close = async () => {
    clearInterval(dryTimer);
    await core.close();
  };
  log.debug(
    `on for site ${site} (key v${parsed.version ?? "?"}, fingerprint ${keyFingerprint(parsed.secret)}${secrets.length > 1 ? ", plus the previous key" : ""}); collector ${collector}; blocking ${blocking}${blockCfg?.dryRun.size && !allDry ? ` (dry run: ${[...blockCfg.dryRun].join(", ")})` : ""}; client address ${typeof o.clientIp === "function" ? "custom" : JSON.stringify(o.clientIp)}${platform ? ` (host: ${platform})` : ""}; source maps ${denyMaps ? "denied" : "allowed"}`,
  );
  return middleware;
}

export default reguard;

function safeIf<R>(fn: ((req: R) => boolean) | undefined, req: R, name: string, log: Log): boolean {
  if (!fn) return false;
  try {
    return fn(req) === true;
  } catch (e) {
    log.once(`${name}-threw`, "warn", `${name} threw (${errorText(e)}): treated as false`);
    return false;
  }
}

/**
 * Calls `cb` once, as the response's headers go out (`writeHead`, or implicitly on the first write or
 * `end`, which Node routes through `writeHead` too), with the status and content type.
 */
function onHeaders(res: ServerResponse, cb: (status: number, contentType: string) => void): void {
  const writeHead = res.writeHead as unknown as (...a: unknown[]) => unknown;
  let done = false;
  (res as unknown as { writeHead: (...a: unknown[]) => unknown }).writeHead = function (this: ServerResponse, ...a: unknown[]) {
    const out = writeHead.apply(this, a);
    if (!done) {
      done = true;
      let contentType = String(res.getHeader("content-type") ?? "");
      if (!contentType) {
        // Headers handed straight to writeHead (no setHeader before) aren't visible to getHeader.
        const h = a.find((x, i) => i > 0 && x !== null && typeof x === "object");
        if (Array.isArray(h)) {
          for (let i = 0; i + 1 < h.length; i += 2) if (String(h[i]).toLowerCase() === "content-type") contentType = String(h[i + 1]);
        } else if (h) {
          for (const [k, v] of Object.entries(h as Record<string, unknown>)) if (k.toLowerCase() === "content-type") contentType = String(v);
        }
      }
      try {
        cb(res.statusCode, contentType);
      } catch {
        /* never into the app's response */
      }
    }
    return out;
  };
}

/**
 * Adds the script tag right after <head> in uncompressed HTML responses, streaming: only the start
 * of the page is held back, until </head> shows whether the tag is already there. Works on bytes,
 * so any ASCII-compatible charset passes through intact. When the page's Content-Security-Policy
 * allows scripts by nonce, the tag carries that nonce. Compressed responses (add reguard() after
 * compression() so it sees the page first), HEAD, 204/206/304 and pages with no <head> in their
 * first 64 KB pass through untouched.
 */
function injectTag(req: IncomingMessage, res: ServerResponse, settings: TagSettings): { cancel(): void } {
  let mode: "undecided" | "scan" | "pass" = "undecided";
  let held: Buffer[] = [];
  let tag = Buffer.alloc(0);
  const origWrite = res.write.bind(res) as (...a: unknown[]) => boolean;
  const origEnd = res.end.bind(res) as (...a: unknown[]) => ServerResponse;
  const origWriteHead = res.writeHead.bind(res) as (...a: unknown[]) => ServerResponse;

  const decide = () => {
    if (mode !== "undecided") return;
    const ct = String(res.getHeader("content-type") ?? "");
    const html =
      /^\s*text\/html/i.test(ct) &&
      !/charset\s*=\s*"?utf-16/i.test(ct) &&
      !res.getHeader("content-encoding") &&
      !res.getHeader("content-range") &&
      req.method !== "HEAD" &&
      ![204, 206, 304].includes(res.statusCode);
    mode = html ? "scan" : "pass";
    if (html) {
      res.removeHeader("content-length");
      const csp = res.getHeader("content-security-policy");
      tag = Buffer.from(renderScriptTag(settings, cspNonce(Array.isArray(csp) ? csp.join(", ") : csp === undefined ? undefined : String(csp))));
    }
  };
  const toBuffer = (chunk: unknown, encoding: unknown): Buffer | null =>
    typeof chunk === "string"
      ? Buffer.from(chunk, (typeof encoding === "string" ? encoding : "utf8") as BufferEncoding)
      : chunk instanceof Uint8Array
        ? Buffer.from(chunk)
        : null;
  /** The held bytes with the tag added, or null while </head> may still arrive. */
  const release = (final: boolean): Buffer | null => {
    const buf = held.length === 1 ? held[0]! : Buffer.concat(held);
    const text = buf.toString("latin1"); // one char per byte: indexes are byte offsets
    const lower = text.toLowerCase();
    const headClose = lower.search(/<\/head[\t\n\f\r >]/); // not </header>
    if (headClose === -1 && !final && buf.length < SCAN_LIMIT) return null;
    mode = "pass";
    held = [];
    const head = headClose === -1 ? lower : lower.slice(0, headClose);
    if (head.includes("/_s/sdk") || head.includes("re-detect.js")) return buf;
    const open = /<head(?:\s[^>]*)?>/i.exec(text);
    const at = open && (headClose === -1 || open.index < headClose) ? open.index + open[0].length : headClose;
    return at === -1 ? buf : Buffer.concat([buf.subarray(0, at), tag, buf.subarray(at)]);
  };

  const r = res as unknown as Record<"write" | "end" | "writeHead", (...a: unknown[]) => unknown>;
  r.writeHead = (statusCode: unknown, ...rest: unknown[]) => {
    // Fold headers passed here into the response first, so the content type is known.
    const reason = typeof rest[0] === "string" ? rest[0] : undefined;
    const hdrs = reason !== undefined ? rest[1] : rest[0];
    if (Array.isArray(hdrs)) {
      const grouped = new Map<string, { name: string; values: string[] }>();
      for (let i = 0; i + 1 < hdrs.length; i += 2) {
        const name = String(hdrs[i]);
        const g = grouped.get(name.toLowerCase()) ?? { name, values: [] };
        g.values.push(String(hdrs[i + 1]));
        grouped.set(name.toLowerCase(), g);
      }
      for (const g of grouped.values()) res.setHeader(g.name, g.values.length === 1 ? g.values[0]! : g.values);
    } else if (hdrs && typeof hdrs === "object") {
      for (const [k, v] of Object.entries(hdrs)) if (v !== undefined) res.setHeader(k, v as string | string[] | number);
    }
    if (typeof statusCode === "number") res.statusCode = statusCode;
    decide();
    return reason !== undefined ? origWriteHead(res.statusCode, reason) : origWriteHead(res.statusCode);
  };
  r.write = (chunk: unknown, encoding?: unknown, cb?: unknown) => {
    decide();
    if (mode !== "scan") return origWrite(chunk, encoding, cb);
    const callback = typeof encoding === "function" ? encoding : cb;
    const b = toBuffer(chunk, encoding);
    if (b) held.push(b);
    const out = release(false);
    if (out === null) {
      if (typeof callback === "function") process.nextTick(callback as () => void);
      return true;
    }
    return typeof callback === "function" ? origWrite(out, callback) : origWrite(out);
  };
  r.end = (chunk?: unknown, encoding?: unknown, cb?: unknown) => {
    decide();
    if (mode !== "scan") return origEnd(chunk, encoding, cb);
    const callback = [chunk, encoding, cb].find((x) => typeof x === "function");
    if (typeof chunk !== "function" && chunk != null) {
      const b = toBuffer(chunk, encoding);
      if (b) held.push(b);
    }
    const out = release(true) ?? Buffer.alloc(0);
    return callback ? origEnd(out, callback) : origEnd(out);
  };
  return {
    cancel() {
      if (mode === "undecided") mode = "pass";
    },
  };
}

/** Whether the browser reached this site securely (HTTPS or loopback): it sends fetch metadata only then. */
function secureRequest(req: IncomingMessage): boolean | undefined {
  const proto = header(req.headers, "x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase();
  if (proto === "https" || (req.socket as { encrypted?: boolean } | undefined)?.encrypted) return true;
  const host = (header(req.headers, "host") ?? "").toLowerCase().replace(/:\d+$/, "");
  if (host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host.endsWith(".localhost")) return true;
  if (proto === "http") return false;
  return undefined;
}

function header(h: IncomingHttpHeaders, name: string): string | undefined {
  const v = h[name];
  return Array.isArray(v) ? v.join(", ") : v;
}

// ---------------------------------------------------------------------------------------------
// createReDetect(): the lower-level API
// ---------------------------------------------------------------------------------------------

export interface ReDetectServerOptions {
  /** The site's public id. */
  site: string;
  /** The site's key: the `rgk.…` key or, for sites set up before v0.4, the bare secret. Server-side only. */
  siteKey: string;
  /** The collector's base URL including its prefix, e.g. "https://api.reguard.site/_s". */
  collector: string;
  /** First-party path the browser SDK uses on this origin (default "/_s"). */
  prefix?: string;
  /** Also describe every request that carries no SDK session (default false). */
  includeSessionless?: boolean;
  /**
   * Describe cookieless requests worth watching (default true): scanners, crawlers, site copiers,
   * HTTP libraries and clients that only pretend to be browsers, scanner paths, source maps and
   * not-found answers. Tools that never run the page never get a session; Reguard groups these per
   * visitor through a keyed hash of the address (the address itself never leaves this process).
   */
  watchSessionless?: boolean;
  /** Paths never described, e.g. health checks. */
  ignore?: (path: string) => boolean;
  /** What Reguard receives (see ReguardOptions.collect). */
  collect?: CollectOptions | CollectSettings;
  flushIntervalMs?: number;
  maxQueue?: number;
  fetch?: typeof fetch;
  onError?: (error: unknown) => void;
}

/** reguard()'s wiring into createReDetect (not a public API). */
interface Wiring {
  health?: Health;
  log?: Log;
  timeoutMs?: number;
  address?: (req: ReguardRequest) => ResolvedAddress;
  ignored?: (req: ReguardRequest, p: CanonicalPath) => boolean;
  decided?: (req: ReguardRequest) => Decision | undefined;
}

interface ServerEvent {
  sid?: string;
  /** Keyed hash of the address, for requests without a session (absent with collect.addresses "off"). */
  visitor?: string;
  at: number;
  method: string;
  /** Masked path and parameter names only: values never leave this process. Empty with collect.pages "hashed" or "off". */
  url: string;
  /** Keyed hash of the raw path, so distinct items still count when ids are masked (absent with collect.pages "off"). */
  item?: string;
  /** In place of the path (collect.pages "hashed" or "off"): its kind, and well-known scanner targets or crawler files by name. */
  traits?: PathTraits;
  status: number;
  headers: Record<string, string>;
  client: Record<string, unknown>;
  exchange?: ExchangeDescription;
  /** reguard() answered 429 for going faster than a person (block.pace). */
  pace?: PaceKind;
  /** What reguard() decided (or, in a dry run, would have). */
  decision?: { reason: BlockReason; dryRun: boolean };
  /** The request came from your own network (no public address): never paced. */
  internal?: true;
}

const HOP_BY_HOP = new Set(["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length"]);

/** A standalone ArrayBuffer copy: accepted as a fetch body under both Node and DOM typings. */
function toArrayBuffer(b: Buffer): ArrayBuffer {
  const ab = new ArrayBuffer(b.byteLength);
  new Uint8Array(ab).set(b);
  return ab;
}

export function createReDetect(opts: ReDetectServerOptions, wiring: Wiring = {}) {
  const prefix = (opts.prefix ?? "/_s").replace(/\/$/, "");
  const collector = opts.collector.replace(/\/$/, "");
  const secret = parseSiteKey(opts.siteKey)?.secret ?? opts.siteKey;
  const doFetch = opts.fetch ?? fetch;
  const onError = opts.onError ?? (() => {});
  const log = wiring.log ?? makeLog(undefined, false);
  const health = wiring.health ?? new Health(log);
  const timeoutMs = wiring.timeoutMs ?? 10_000;
  const addressFor = (req: ReguardRequest): ResolvedAddress => wiring.address?.(req) ?? addressOf(req);
  const collect = resolveCollect(opts.collect, (m) => log.once(`collect:${m}`, "warn", m));
  const skipped = protectionMatcher(collect.skip);
  const forward = collect.requests;
  const siteTag = siteTagOf(opts.site, secret);
  const maxQueue = opts.maxQueue ?? 5000;
  const hash = (s: string) => createHmac("sha256", secret).update(s).digest("base64url").slice(0, 16);
  const queue: ServerEvent[] = [];
  let inflight: Promise<void> | undefined;

  // Claims the collector sends back with its reply to a batch: sessions by id, visitors by keyed
  // hash. Blocking can then act without the browser (no script, dropped cookies, a lifted verdict).
  const pushed = new Map<string, { claims: VerdictClaim[]; until: number; vid?: string }>();
  const PUSHED_TTL_MS = 10 * 60_000;
  const vidOf = (v: unknown) => (typeof v === "string" && /^vis_[\w-]{22}$/.test(v) ? v : undefined);
  const isClaims = (c: unknown): c is VerdictClaim[] =>
    Array.isArray(c) && c.every((x) => !!x && typeof (x as VerdictClaim).rule === "string" && typeof (x as VerdictClaim).label === "string" && typeof (x as VerdictClaim).stage === "string");
  const absorb = (body: unknown) => {
    const f = (body as { flagged?: { sessions?: Array<{ sid?: unknown; claims?: unknown; vid?: unknown }>; visitors?: Array<{ visitor?: unknown; claims?: unknown; vid?: unknown }> } } | null)?.flagged;
    if (!f) return;
    const now = Date.now();
    for (const x of f.sessions ?? []) if (typeof x.sid === "string" && isClaims(x.claims)) pushed.set(`s:${x.sid}`, { claims: x.claims, until: now + PUSHED_TTL_MS, vid: vidOf(x.vid) });
    for (const x of f.visitors ?? []) if (typeof x.visitor === "string" && isClaims(x.claims)) pushed.set(`v:${x.visitor}`, { claims: x.claims, until: now + PUSHED_TTL_MS, vid: vidOf(x.vid) });
    if (pushed.size > 50_000) for (const [k, e] of pushed) if (e.until < now) pushed.delete(k);
  };
  /**
   * What the collector last said about this request's session or visitor; null when nothing is
   * flagged. Visitor flags are keyed by the address, which offices and carriers share: they only
   * apply to requests without a verified verdict (`verified: false`) from a public address, never to
   * a person's live session or your own servers.
   */
  const pushedFor = (req: IncomingMessage, verified = false): Verdict | null => {
    if (!pushed.size) return null;
    const sid = cookieValue(header(req.headers, "cookie"), SESSION_COOKIE);
    const a = addressFor(req);
    // A person's browser runs the page and earns its own verdict, so a claim about its address (a
    // scanner on the same office or carrier network) never applies to it, even before that verdict.
    const address = collect.addresses !== "off" && !verified && !a.internal && !presentsAsBrowser(browserHeaders(req.headers)) ? a.address : "";
    const now = Date.now();
    const claims: VerdictClaim[] = [];
    let vid: string | undefined;
    for (const k of [sid ? `s:${sid}` : "", address ? `v:${visitorHash(secret, address)}` : ""]) {
      const e = k ? pushed.get(k) : undefined;
      if (e && e.until > now) {
        claims.push(...e.claims);
        vid ??= e.vid;
      }
    }
    return claims.length ? pushedVerdict(sid ?? "", opts.site, claims, now, vid) : null;
  };

  // Batches go out only while Reguard accepts them (see Health): paused for an hour after a 429
  // (the plan's monthly limit), retried five minutes after the key is rejected.
  const flush = async (): Promise<void> => {
    while (queue.length) {
      if (!health.canSend()) {
        queue.length = 0;
        return;
      }
      const events = queue.splice(0, 500);
      try {
        const res = await doFetch(`${collector}/v1/server`, {
          method: "POST",
          headers: { "content-type": "application/json", authorization: `Bearer ${opts.siteKey}` },
          body: JSON.stringify({ site: opts.site, collect: collectReport(collect), events }),
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (res.status === 429) {
          health.paused();
          onError(new Error("collector answered 429 to /v1/server (monthly usage limit): summaries paused for an hour"));
          queue.length = 0;
          return;
        }
        if (res.status === 401 || res.status === 403) {
          health.rejected(res.status);
          onError(new Error(`collector answered ${res.status} to /v1/server: the site key was rejected`));
          queue.length = 0;
          return;
        }
        if (res.status >= 500) {
          health.failing(`HTTP ${res.status}`);
          onError(new Error(`collector answered ${res.status} to /v1/server`));
          continue;
        }
        if (!res.ok) {
          log.once(`server-${res.status}`, "error", `Reguard refused a batch of summaries (HTTP ${res.status}): please report this with your reguard version`);
          onError(new Error(`collector answered ${res.status} to /v1/server`));
          continue;
        }
        health.ok();
        absorb(await res.json().catch(() => null));
      } catch (e) {
        health.failing((e as { name?: string })?.name === "TimeoutError" ? `no answer within ${timeoutMs} ms` : errorText(e));
        onError(e); // dropped: summaries are best-effort and must never back up the app
      }
    }
  };
  const flushSoon = () => {
    if (queue.length && !inflight) inflight = flush().finally(() => (inflight = undefined));
  };
  let lastUrgent = 0;
  const timer = setInterval(flushSoon, opts.flushIntervalMs ?? 2000);
  timer.unref?.();

  /** Verify the visitor's verdict from a Cookie header. Null when absent, forged, expired or another session's. */
  const readVerdict = (cookieHeader: string | null | undefined) => readVerdictFrom(secret, opts.site, cookieHeader);

  function record(req: ReguardRequest, res: ServerResponse, started: number, bytes: () => number): void {
    try {
      const h = req.headers;
      const sid = cookieValue(header(h, "cookie"), SESSION_COOKIE);
      const url = req.originalUrl ?? req.url ?? "/";
      const secure = secureRequest(req);
      const decision = wiring.decided?.(req);
      const pace = PACED.get(req);
      // A tool at work: a client that isn't a browser, or asks for what only tools ask for.
      const tool = watchworthy({
        userAgent: header(h, "user-agent") ?? "",
        acceptLanguage: header(h, "accept-language"),
        accept: header(h, "accept"),
        secFetchMode: header(h, "sec-fetch-mode"),
        secChUa: header(h, "sec-ch-ua"),
        secure,
        path: url.split("?")[0] ?? url,
        status: res.statusCode,
      });
      if (!sid && !opts.includeSessionless && !decision) {
        // Requests without a session can only be grouped by the visitor's address: with addresses
        // "off" there is nothing to group them by, so they are not sent at all.
        if (opts.watchSessionless === false || collect.addresses === "off") return;
        if (!tool) return;
      }
      // Without a session the collector groups requests per visitor: a keyed hash of the address
      // (none at all when the site keeps addresses to itself).
      const a = addressFor(req);
      const visitor = !sid && a.address && collect.addresses !== "off" ? visitorHash(secret, a.address) : undefined;
      const contentType = String(res.getHeader("content-type") ?? "");
      const requestBytes = Number(header(h, "content-length") ?? 0) || 0;
      const speculative = isSpeculativeHeaders((n) => header(h, n));
      let exchange: ExchangeDescription | undefined;
      if (!speculative && isApiLike(url, contentType, requestBytes)) {
        const body = req.body;
        const bodyText = typeof body === "string" ? body : body && typeof body === "object" ? JSON.stringify(body) : "";
        const requestContentType = typeof body === "object" && body ? "application/json" : (header(h, "content-type") ?? "");
        exchange = describeExchange(hash, {
          method: req.method ?? "GET",
          url,
          requestContentType,
          requestBody: bodyText.slice(0, 65_536),
          requestBytes,
          status: res.statusCode,
          responseContentType: contentType,
          responseBytes: bytes(),
        });
      }
      const order: string[] = [];
      for (let i = 0; i < req.rawHeaders.length; i += 2) order.push(String(req.rawHeaders[i]).toLowerCase());
      const picked: Record<string, string> = {};
      for (const n of ["rsc", "next-router-prefetch", "sec-purpose", "purpose"]) {
        const v = header(h, n);
        if (v !== undefined) picked[n] = v;
      }
      if (queue.length >= maxQueue) return;
      const pages = collect.pages;
      queue.push({
        sid,
        at: started,
        method: req.method ?? "GET",
        url: pages === "masked" ? privateUrl(url) : "",
        ...(pages !== "off" ? { item: hash(`path:${url.split("?")[0] ?? url}`) } : {}),
        ...(pages !== "masked" ? { traits: pathTraits(url, header(h, "rsc") === "1") } : {}),
        status: res.statusCode,
        headers: picked,
        client: {
          ua: header(h, "user-agent") ?? "",
          accept: header(h, "accept") ?? "",
          acceptLanguage: header(h, "accept-language") ?? "",
          secFetchMode: header(h, "sec-fetch-mode"),
          secFetchSite: header(h, "sec-fetch-site"),
          secFetchDest: header(h, "sec-fetch-dest"),
          secChUa: header(h, "sec-ch-ua"),
          hasCookie: Boolean(header(h, "cookie")),
          hasReferer: Boolean(header(h, "referer")),
          httpVersion: req.httpVersion,
          order,
          ...(secure !== undefined ? { secure } : {}),
        },
        ...(visitor ? { visitor } : {}),
        ...(exchange ? { exchange: withoutEndpoint(exchange, pages, hash) } : {}),
        ...(pace ? { pace } : {}),
        ...(decision ? { decision: { reason: decision.reason, dryRun: decision.dryRun } } : {}),
        ...(a.internal ? { internal: true as const } : {}),
      });
      // A decision (going faster than a person, a block) or a tool's request (a session lifted into a
      // script, a scanner): Reguard judges now, not at the next tick; at most twice a second.
      if (decision || (tool && Date.now() - lastUrgent >= 500)) {
        lastUrgent = Date.now();
        flushSoon();
      }
    } catch (e) {
      onError(e);
    }
  }

  /** Count response bytes and queue a summary once the response has finished. */
  function track(req: ReguardRequest, res: ServerResponse): void {
    const started = Date.now();
    const p = canonicalPath(req.originalUrl ?? req.url ?? "/");
    if (!forward || isReguardPath(p.decoded) || p.raw.startsWith(`${prefix}/`) || matchesEither(skipped, p) || matchesEither((x) => !!opts.ignore?.(x), p) || wiring.ignored?.(req, p)) return;
    let n = 0;
    const write = res.write.bind(res) as (...a: unknown[]) => boolean;
    const end = res.end.bind(res) as (...a: unknown[]) => ServerResponse;
    const count = (chunk: unknown) => {
      if (typeof chunk === "string") n += Buffer.byteLength(chunk);
      else if (chunk instanceof Uint8Array) n += chunk.byteLength;
    };
    (res as unknown as { write: (...a: unknown[]) => boolean }).write = (...a: unknown[]) => {
      count(a[0]);
      return write(...a);
    };
    (res as unknown as { end: (...a: unknown[]) => ServerResponse }).end = (...a: unknown[]) => {
      if (typeof a[0] !== "function") count(a[0]);
      return end(...a);
    };
    res.once("finish", () => record(req, res, started, () => n));
  }

  /** Connect/Express middleware: `req.reguard` (and `req.reDetect`) = verified verdict or null; summaries queued after the response. */
  function middleware() {
    return (req: ReguardRequest, res: ServerResponse, next: Next): void => {
      track(req, res);
      readVerdict(header(req.headers, "cookie")).then(
        (v) => {
          req.reDetect = v;
          req.reguard = v;
          next();
        },
        () => {
          req.reDetect = null;
          req.reguard = null;
          next();
        },
      );
    };
  }

  /** Forward `/_s/*` to the collector (mount it at the prefix: `app.use("/_s", reDetect.route())`). reguard() does this for you. */
  function route() {
    return async (req: ReguardRequest, res: ServerResponse): Promise<void> => {
      try {
        const full = req.originalUrl ?? req.url ?? "/";
        const rest = full.startsWith(prefix) ? full.slice(prefix.length) : (req.url ?? "/");
        // Like reguard(): the visitor's cookies, credentials and address never leave your server; only
        // Reguard's own session cookie, the signed site tag and the visitor's keyed hash are passed on.
        const headers = headersForReguard(req, secret, siteTag, collect);
        for (const k of HOP_BY_HOP) headers.delete(k);
        let body: Buffer | undefined;
        if (req.method !== "GET" && req.method !== "HEAD") {
          const chunks: Buffer[] = [];
          let size = 0;
          for await (const c of req) {
            size += (c as Buffer).length;
            if (size > 1_048_576) throw new Error("request body over 1 MiB");
            chunks.push(c as Buffer);
          }
          body = Buffer.concat(chunks);
        }
        const r = await doFetch(`${collector}${rest}`, { method: req.method, headers, body: body ? toArrayBuffer(body) : undefined, redirect: "manual", signal: AbortSignal.timeout(timeoutMs) });
        res.statusCode = r.status;
        r.headers.forEach((v, k) => {
          if (!["content-encoding", "content-length", "transfer-encoding", "connection", "set-cookie"].includes(k)) res.setHeader(k, v);
        });
        const cookies = r.headers.getSetCookie?.() ?? [];
        if (cookies.length) res.setHeader("set-cookie", cookies);
        res.end(Buffer.from(await r.arrayBuffer()));
      } catch (e) {
        onError(e);
        if (!res.headersSent) res.statusCode = 502;
        res.end();
      }
    };
  }

  return {
    middleware,
    route,
    track,
    readVerdict,
    /** Claims the collector pushed back for this request's session or visitor (null: none). */
    pushedFor,
    /** For fetch-style handlers (Next.js route handlers, edge functions): pass `request.headers`. */
    readVerdictFromHeaders: (headers: { get(name: string): string | null }) => readVerdict(headers.get("cookie")),
    /** Summaries waiting to be sent. */
    queued: () => queue.length,
    /** Send queued summaries now (e.g. before shutdown). */
    flush: async () => {
      await inflight;
      await flush();
    },
    close: async () => {
      clearInterval(timer);
      await inflight;
      await flush();
    },
  };
}
