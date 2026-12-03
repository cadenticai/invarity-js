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
 * 3. Puts the visitor's verified verdict on `req.reguard` (null when there is none). With
 *    `block: true` it also answers flagged visitors with 429 for you.
 * 4. Sends Reguard short summaries of the requests you serve: keyed hashes and coarse shapes, never
 *    values, so it can see scraping and probing across a visit.
 *
 * `collect` chooses what Reguard receives (page addresses, visitor addresses, browser timings,
 * summaries, pages it never runs on); the tag it adds carries the same choices to the browser.
 *
 * It never throws into your request handling and never delays a response: summaries are queued and
 * sent after the response has finished. With no key configured it passes everything through.
 *
 * `createReDetect()` is the lower-level API (explicit site, key and collector; separate pieces).
 */
import { createHmac } from "node:crypto";
import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from "node:http";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import {
  Allowance,
  BENIGN_TOOL_FAMILIES,
  type CollectOptions,
  type CollectSettings,
  collectAttributes,
  collectReport,
  cookieValue,
  describeExchange,
  type ExchangeDescription,
  isApiLike,
  isSpeculativeHeaders,
  type PagesMode,
  parseSiteKey,
  type PathTraits,
  pathTraits,
  privateUrl,
  requestKind,
  resolveCollect,
  SESSION_COOKIE,
  skipMatcher,
  toolOf,
  type VerdictClaim,
  watchworthy,
} from "@re-detect/shared";
import {
  BLOCK_HTML,
  BLOCK_JSON,
  BLOCK_RETRY_AFTER,
  type BlockOption,
  blockConfig,
  collectorBase,
  envValue,
  freshSeconds,
  isReguardPath,
  PACE_JSON,
  PACE_RETRY_AFTER,
  pushedVerdict,
  readVerdictFrom,
  type Verdict,
  verdictAgeMs,
  wantsPage,
} from "./core.js";

export type { AddressesMode, CollectOptions, Label, PagesMode, Stage, VerdictClaim } from "@re-detect/shared";
export type { BlockOption, PaceConfig, PaceRate, Verdict } from "./core.js";
export { formatSiteKey, parseSiteKey, type ParsedSiteKey } from "@re-detect/shared";

declare global {
  // Express (and anything built on it) sees the verdict on its Request type.
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      reguard?: Verdict | null;
      reDetect?: Verdict | null;
    }
  }
}

// ---------------------------------------------------------------------------------------------
// reguard(): the one-line middleware
// ---------------------------------------------------------------------------------------------

export interface ReguardOptions {
  /** Your site key (`rgk.…`, from the dashboard). Default: process.env.REGUARD_KEY. */
  key?: string;
  /** Where Reguard answers. Default: process.env.REGUARD_COLLECTOR or https://api.reguard.site. */
  collector?: string;
  /** Add the script tag to HTML pages. Default true. */
  inject?: boolean;
  /**
   * Answer flagged visitors for you. Default false: you decide, with `req.reguard`. `true` blocks
   * a visitor with any claim; `{ labels, status }` narrows it to some labels and picks the status
   * (default 429). Reguard's own /_s/* paths are never blocked.
   */
  block?: BlockOption;
  /** Send request summaries to Reguard. Default true. (`collect.requests: false` does the same.) */
  forward?: boolean;
  /**
   * Source maps (`*.map`): "deny" answers 404 and drops SourceMap headers, so your original source
   * never leaves your server; requests for them are still reported. Default "deny" when `block` is
   * set, else "allow". Keep maps for your error tracker by uploading them to it privately.
   */
  sourceMaps?: "deny" | "allow";
  /** Paths never summarized (e.g. health checks). */
  ignore?: (path: string) => boolean;
  /**
   * What Reguard receives, from your server and from the browser (the tag carries the same choices):
   * - `pages`: "masked" (default) sends page and API addresses with ids, emails and long tokens
   *   replaced; "hashed" sends only a keyed hash of each address and the kind of request; "off" only
   *   the kind of request.
   * - `addresses`: "hashed" (default) sends the visitor's address only as a keyed hash; "off" sends
   *   nothing about it.
   * - `behavior`: false stops click, key, scroll and pointer timings from the browser.
   * - `requests`: false stops request summaries (the same as `forward: false`).
   * - `skip`: pages Reguard never runs on or reports, e.g. ["/account/*"].
   */
  collect?: CollectOptions;
  /**
   * Summarize cookieless requests worth watching (scanners, crawlers, site copiers, scripts, scanner
   * paths, source maps, not-found answers). Default true. Addresses are sent only as a keyed hash.
   */
  watchSessionless?: boolean;
  /** Advanced: custom fetch, error hook, summary flush interval. */
  fetch?: typeof fetch;
  onError?: (error: unknown) => void;
  flushIntervalMs?: number;
}

export type ReguardRequest = IncomingMessage & {
  originalUrl?: string;
  body?: unknown;
  reguard?: Verdict | null;
  /** Alias of `reguard`, for code written against 0.3. */
  reDetect?: Verdict | null;
};
type Next = (err?: unknown) => void;

export interface ReguardMiddleware {
  (req: IncomingMessage, res: ServerResponse, next: Next): void;
  /** The site id read from the key (undefined when no key is configured). */
  readonly site: string | undefined;
  /** Send queued summaries now. */
  flush(): Promise<void>;
  /** Stop the summary timer and send what's queued (e.g. on shutdown). */
  close(): Promise<void>;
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
  /^(?:x-forwarded-for|forwarded|x-real-ip|x-original-forwarded-for|x-envoy-external-address|x-nf-client-connection-ip|x-vercel-forwarded-for|x-vercel-proxied-for)$|client-?ip|connecting-ip|^cf-ip|^cf-(?:region|metro|postal|timezone)|^x-vercel-ip-|^cloudfront-viewer-|^x-appengine-(?:user-ip|city|country|region)/;
const SCAN_LIMIT = 64 * 1024;
let warned = false;
const warnedCollect = new Set<string>();
function warnCollect(message: string): void {
  if (warnedCollect.has(message)) return;
  warnedCollect.add(message);
  console.warn(`[reguard] ${message}`);
}

/** Keyed hash of the visitor's address (never the address itself): groups cookieless visits. */
function visitorHash(secret: string, address: string): string {
  return createHmac("sha256", secret).update(`visitor:${address}`).digest("base64url").slice(0, 22);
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

/** The visitor's address as your server sees it: the first X-Forwarded-For entry, else the socket peer. */
function addressOf(req: IncomingMessage): string {
  return header(req.headers, "x-forwarded-for")?.split(",")[0]?.trim() || req.socket?.remoteAddress || "";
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
  headers.set("x-reguard-visitor", visitorHeader(secret, addressOf(req), collect.addresses));
  return headers;
}

function siteTagOf(site: string, secret: string): string {
  return `${site}.${createHmac("sha256", secret).update(`prefix:${site}`).digest("base64url").slice(0, 16)}`;
}

const escapeAttr = (v: string) => v.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

/**
 * The tag reguard() adds to your pages: the site, any data choices that differ from the defaults,
 * and with `block.require` how often (seconds) the page must refresh its verdict while it calls your API.
 */
function scriptTag(site: string, collect: CollectSettings, fresh?: number): string {
  const attrs = Object.entries({ ...collectAttributes(collect), ...(fresh ? { "data-fresh": String(fresh) } : {}) })
    .map(([k, v]) => ` ${k}="${escapeAttr(v)}"`)
    .join("");
  return `<script async src="${PREFIX}/sdk.js" data-site="${site.replace(/[^\w.-]/g, "")}"${attrs}></script>`;
}

type PaceKind = "document" | "api" | "notfound";
/** Requests reguard() slowed down, so their summary says so (and goes out at once). */
const PACED = new WeakMap<IncomingMessage, PaceKind>();

function paceResponse(req: IncomingMessage, res: ServerResponse): void {
  res.statusCode = 429;
  res.setHeader("retry-after", PACE_RETRY_AFTER);
  res.setHeader("cache-control", "no-store");
  if (wantsPage((n) => header(req.headers, n))) {
    res.setHeader("content-type", "text/plain; charset=utf-8");
    res.end("Too many requests. Slow down and try again in a moment.");
  } else {
    res.setHeader("content-type", "application/json");
    res.end(PACE_JSON);
  }
}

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

/** Express/Connect middleware: `app.use(reguard())`. */
export function reguard(options: ReguardOptions = {}): ReguardMiddleware {
  const key = (options.key ?? envValue("REGUARD_KEY"))?.trim();
  const parsed = parseSiteKey(key);
  if (!parsed?.site) {
    if (!warned) {
      warned = true;
      console.warn(
        parsed
          ? "[reguard] this key has no site id (keys from before v0.4). Use the rgk.… key from your dashboard. Passing requests through."
          : "[reguard] REGUARD_KEY is not set. Passing requests through.",
      );
    }
    const passthrough = ((_req: IncomingMessage, _res: ServerResponse, next: Next) => next()) as ReguardMiddleware;
    Object.defineProperty(passthrough, "site", { value: undefined });
    passthrough.flush = async () => {};
    passthrough.close = async () => {};
    return passthrough;
  }

  const site = parsed.site;
  const siteTag = siteTagOf(site, parsed.secret);
  const collector = collectorBase(options.collector ?? envValue("REGUARD_COLLECTOR"));
  const doFetch = options.fetch ?? fetch;
  const onError = options.onError ?? (() => {});
  const collect = resolveCollect(options.collect, warnCollect);
  const skipped = skipMatcher(collect.skip);
  const core = createReDetect({
    site,
    siteKey: key!, // the whole rgk key: summaries authenticate with it, verdicts verify with its secret
    collector: `${collector}${PREFIX}`,
    forward: options.forward ?? true,
    ignore: options.ignore,
    watchSessionless: options.watchSessionless,
    collect,
    fetch: doFetch,
    onError,
    flushIntervalMs: options.flushIntervalMs,
  });
  const blockCfg = blockConfig(options.block);
  const tag = Buffer.from(scriptTag(site, collect, freshSeconds(blockCfg)));
  const required = blockCfg?.require ? skipMatcher(blockCfg.require) : undefined;
  const denyMaps = (options.sourceMaps ?? (blockCfg ? "deny" : "allow")) === "deny";
  // A verified verdict that aged past requireMaxAgeMs gets one short refresh grace (per verdict).
  const refresh = new Map<string, { until: number; left: number }>();
  // Pace (blockConfig): token buckets per address for clients that don't present as a browser, and
  // per page session for `require` API calls; an address that runs out of not-found answers cools down.
  const pace = blockCfg?.pace ?? null;
  const rate = (r: { burst: number; perSecond: number }) => new Allowance(r.burst, r.perSecond / 1000, 50_000);
  const paceDocs = pace ? rate(pace.documents) : undefined;
  const paceApi = pace ? rate(pace.api) : undefined;
  const paceMisses = pace ? rate(pace.notFound) : undefined;
  const cooling = new Map<string, number>();
  const addressKey = (req: IncomingMessage) => `v:${visitorHash(parsed.secret, addressOf(req))}`;
  /** Whether this request is over pace (and which limit), counting it if not. */
  const paceOf = (req: IncomingMessage, res: ServerResponse, path: string): PaceKind | undefined => {
    if (!pace) return undefined;
    const get = (n: string) => header(req.headers, n);
    const now = Date.now();
    // Browsers send Sec-Fetch-* on everything (Chrome, Edge, Firefox, Safari 16.4+): they are never
    // paced by address, so people behind one office or carrier address are never slowed.
    const browser = get("sec-fetch-dest") !== undefined;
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
      if ((req.method === "GET" || req.method === "HEAD") && requestKind(path) === "document" && !isSpeculativeHeaders(get) && !paceDocs!.take(key, now)) return "document";
    }
    if (required?.(path)) {
      const sid = cookieValue(get("cookie"), SESSION_COOKIE);
      if (!paceApi!.take(sid ? `s:${sid}` : addressKey(req), now)) return "api";
    }
    return undefined;
  };
  // Tagged pages served per visitor (keyed hash): a page's own first calls may beat its script's first
  // report. `pages` counts pages in a row with no verified verdict; a live script resets it.
  const grace = new Map<string, { at: number; left: number; pages: number }>();
  const visitorOf = (req: IncomingMessage) => (collect.addresses !== "off" ? visitorHash(parsed.secret, addressOf(req)) : undefined);

  async function proxy(req: ReguardRequest, res: ServerResponse): Promise<void> {
    try {
      const url = req.originalUrl ?? req.url ?? "/";
      const headers = headersForReguard(req, parsed!.secret, siteTag, collect);
      const init: RequestInit & { duplex?: "half" } = { method: req.method, headers, redirect: "manual" };
      if (req.method !== "GET" && req.method !== "HEAD") {
        const consumed = req.readableEnded || (req as { _body?: boolean })._body === true;
        if (!consumed) {
          init.body = Readable.toWeb(req) as unknown as ReadableStream<Uint8Array>;
          init.duplex = "half";
        } else if (req.body !== undefined) {
          // A body parser ran first: send what it parsed.
          const b = req.body;
          init.body = Buffer.isBuffer(b) ? new Uint8Array(b) : typeof b === "string" ? b : JSON.stringify(b);
        }
      }
      const r = await doFetch(`${collector}${url}`, init);
      res.statusCode = r.status;
      r.headers.forEach((v, k) => {
        if (!STRIP_FROM_RESPONSE.has(k)) res.setHeader(k, v);
      });
      const cookies = r.headers.getSetCookie?.() ?? [];
      if (cookies.length) res.setHeader("set-cookie", cookies);
      if (r.body && req.method !== "HEAD") await pipeline(Readable.fromWeb(r.body as Parameters<typeof Readable.fromWeb>[0]), res);
      else res.end();
    } catch (e) {
      if ((e as { code?: string })?.code !== "ERR_STREAM_PREMATURE_CLOSE") onError(e);
      if (!res.headersSent) {
        res.statusCode = 502;
        res.end();
      } else res.destroy();
    }
  }

  const middleware = ((req: ReguardRequest, res: ServerResponse, next: Next): void => {
    const path = (req.originalUrl ?? req.url ?? "/").split("?")[0] ?? "/";
    if (isReguardPath(path)) {
      void proxy(req, res);
      return;
    }
    core.track(req, res);
    if (denyMaps) {
      if (/\.map$/i.test(path)) {
        res.statusCode = 404;
        res.setHeader("cache-control", "no-store");
        res.end();
        return;
      }
      stripSourceMapHeaders(res);
    }
    const paced = paceOf(req, res, path);
    if (paced) {
      PACED.set(req, paced);
      paceResponse(req, res);
      return;
    }
    // Pages the site keeps out of Reguard get no tag (and no summaries: see track). Blocking still
    // applies there, from the verdict the visitor earned elsewhere: it reads a cookie, sends nothing.
    const injection = options.inject !== false && !skipped(path) ? injectTag(req, res, tag) : undefined;
    core.readVerdict(header(req.headers, "cookie")).then(
      (v) => {
        req.reguard = v;
        req.reDetect = v;
        if (blockCfg) {
          const opt = { labels: blockCfg.labels, minStage: blockCfg.minStage };
          let deny = !!v?.flagged(opt) || !!core.pushedFor(req, !!v)?.flagged(opt);
          const fresh = !!v && verdictAgeMs(v) <= blockCfg.maxAgeMs;
          if (required && fresh) {
            const g = grace.get(visitorOf(req) ?? "");
            if (g) g.pages = 0; // the script is alive on this visitor's pages
          }
          if (!deny && required?.(path) && !fresh) {
            const now = Date.now();
            // A verified verdict that has aged (an open page back from idle; its script refreshes as
            // the page calls): a few calls, once per verdict. A lifted cookie gets these once.
            let r = v ? refresh.get(`${v.sid}:${v.exp}`) : undefined;
            if (v && !r) {
              r = { until: now + blockCfg.refreshMs, left: blockCfg.refreshRequests };
              refresh.set(`${v.sid}:${v.exp}`, r);
              if (refresh.size > 50_000) for (const [k, x] of refresh) if (x.until < now) refresh.delete(k);
            }
            if (r && now <= r.until && r.left > 0) r.left--;
            else {
              const key = visitorOf(req);
              const g = key ? grace.get(key) : undefined;
              if (g && now - g.at <= blockCfg.graceMs && g.left > 0) g.left--;
              else deny = true;
            }
          }
          if (deny) {
            injection?.cancel();
            blockResponse(req, res, blockCfg.status);
            return;
          }
          if (required && !required(path) && req.method !== "HEAD" && wantsPage((n) => header(req.headers, n))) {
            const key = visitorOf(req);
            // Only a page actually served (an HTML answer, which carries the tag) opens a grace and
            // counts as a page: a redirect loads no script, so it does neither.
            if (key)
              onHeaders(res, (status, contentType) => {
                if (!/^\s*text\/html/i.test(contentType) || (status >= 300 && status < 400) || status === 204) return;
                const g = grace.get(key) ?? { at: 0, left: 0, pages: 0 };
                g.pages = fresh ? 0 : g.pages + 1;
                g.at = Date.now();
                g.left = g.pages <= blockCfg.gracePages ? blockCfg.graceRequests : 0;
                grace.set(key, g);
                if (grace.size > 50_000) for (const [k, x] of grace) if (Date.now() - x.at > 10 * 60_000) grace.delete(k);
              });
          }
        }
        next();
      },
      () => {
        req.reguard = null;
        req.reDetect = null;
        next();
      },
    );
  }) as ReguardMiddleware;
  Object.defineProperty(middleware, "site", { value: site });
  middleware.flush = core.flush;
  middleware.close = core.close;
  return middleware;
}

export default reguard;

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

function blockResponse(req: IncomingMessage, res: ServerResponse, status: number): void {
  const page = wantsPage((n) => header(req.headers, n));
  res.statusCode = status;
  res.setHeader("retry-after", BLOCK_RETRY_AFTER);
  res.setHeader("cache-control", "no-store");
  res.setHeader("content-type", page ? "text/html; charset=utf-8" : "application/json");
  res.end(page ? BLOCK_HTML : BLOCK_JSON);
}

/**
 * Adds the script tag right after <head> in uncompressed HTML responses, streaming: only the start
 * of the page is held back, until </head> shows whether the tag is already there. Works on bytes,
 * so any ASCII-compatible charset passes through intact. Compressed responses (add reguard() after
 * compression() so it sees the page first), HEAD, 204/206/304 and pages with no <head> in their
 * first 64 KB pass through untouched.
 */
function injectTag(req: IncomingMessage, res: ServerResponse, tag: Buffer): { cancel(): void } {
  let mode: "undecided" | "scan" | "pass" = "undecided";
  let held: Buffer[] = [];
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
    if (html) res.removeHeader("content-length");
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
  /** Send request summaries to the collector (default true). */
  forward?: boolean;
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
  collect?: CollectOptions;
  flushIntervalMs?: number;
  maxQueue?: number;
  fetch?: typeof fetch;
  onError?: (error: unknown) => void;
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
}

const HOP_BY_HOP = new Set(["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length"]);

/** A standalone ArrayBuffer copy: accepted as a fetch body under both Node and DOM typings. */
function toArrayBuffer(b: Buffer): ArrayBuffer {
  const ab = new ArrayBuffer(b.byteLength);
  new Uint8Array(ab).set(b);
  return ab;
}

export function createReDetect(opts: ReDetectServerOptions) {
  const prefix = (opts.prefix ?? "/_s").replace(/\/$/, "");
  const collector = opts.collector.replace(/\/$/, "");
  const secret = parseSiteKey(opts.siteKey)?.secret ?? opts.siteKey;
  const doFetch = opts.fetch ?? fetch;
  const onError = opts.onError ?? (() => {});
  const collect = resolveCollect(opts.collect, warnCollect);
  const skipped = skipMatcher(collect.skip);
  const forward = (opts.forward ?? true) && collect.requests;
  const siteTag = siteTagOf(opts.site, secret);
  const maxQueue = opts.maxQueue ?? 5000;
  const hash = (s: string) => createHmac("sha256", secret).update(s).digest("base64url").slice(0, 16);
  const queue: ServerEvent[] = [];
  let inflight: Promise<void> | undefined;

  // Claims the collector sends back with its reply to a batch: sessions by id, visitors by keyed
  // hash. Blocking can then act without the browser (no script, dropped cookies, a lifted verdict).
  const pushed = new Map<string, { claims: VerdictClaim[]; until: number }>();
  const PUSHED_TTL_MS = 10 * 60_000;
  const isClaims = (c: unknown): c is VerdictClaim[] =>
    Array.isArray(c) && c.every((x) => !!x && typeof (x as VerdictClaim).rule === "string" && typeof (x as VerdictClaim).label === "string" && typeof (x as VerdictClaim).stage === "string");
  const absorb = (body: unknown) => {
    const f = (body as { flagged?: { sessions?: Array<{ sid?: unknown; claims?: unknown }>; visitors?: Array<{ visitor?: unknown; claims?: unknown }> } } | null)?.flagged;
    if (!f) return;
    const now = Date.now();
    for (const x of f.sessions ?? []) if (typeof x.sid === "string" && isClaims(x.claims)) pushed.set(`s:${x.sid}`, { claims: x.claims, until: now + PUSHED_TTL_MS });
    for (const x of f.visitors ?? []) if (typeof x.visitor === "string" && isClaims(x.claims)) pushed.set(`v:${x.visitor}`, { claims: x.claims, until: now + PUSHED_TTL_MS });
    if (pushed.size > 50_000) for (const [k, e] of pushed) if (e.until < now) pushed.delete(k);
  };
  /**
   * What the collector last said about this request's session or visitor; null when nothing is
   * flagged. Visitor flags are keyed by the address, which offices and carriers share: they only
   * apply to requests without a verified verdict (`verified: false`), never to a person's live session.
   */
  const pushedFor = (req: IncomingMessage, verified = false): Verdict | null => {
    if (!pushed.size) return null;
    const sid = cookieValue(header(req.headers, "cookie"), SESSION_COOKIE);
    const address = collect.addresses !== "off" && !verified ? addressOf(req) : "";
    const now = Date.now();
    const claims: VerdictClaim[] = [];
    for (const k of [sid ? `s:${sid}` : "", address ? `v:${visitorHash(secret, address)}` : ""]) {
      const e = k ? pushed.get(k) : undefined;
      if (e && e.until > now) claims.push(...e.claims);
    }
    return claims.length ? pushedVerdict(sid ?? "", opts.site, claims) : null;
  };

  // The collector answers 429 once the site's plan is over its monthly limit: summaries would only
  // be refused, so they are dropped (not sent) for a while.
  let refusedUntil = 0;
  const REFUSED_BACKOFF_MS = 5 * 60_000;
  const flush = async (): Promise<void> => {
    while (queue.length) {
      if (Date.now() < refusedUntil) {
        queue.length = 0;
        return;
      }
      const events = queue.splice(0, 500);
      try {
        const res = await doFetch(`${collector}/v1/server`, {
          method: "POST",
          headers: { "content-type": "application/json", authorization: `Bearer ${opts.siteKey}` },
          body: JSON.stringify({ site: opts.site, collect: collectReport(collect), events }),
        });
        if (res.status === 429) {
          refusedUntil = Date.now() + REFUSED_BACKOFF_MS;
          onError(new Error("collector answered 429 to /v1/server (monthly usage limit): summaries paused for 5 minutes"));
          queue.length = 0;
          return;
        }
        if (!res.ok) onError(new Error(`collector answered ${res.status} to /v1/server`));
        else absorb(await res.json().catch(() => null));
      } catch (e) {
        onError(e); // dropped: summaries are best-effort and must never back up the app
      }
    }
  };
  const flushSoon = () => {
    if (queue.length && !inflight) inflight = flush().finally(() => (inflight = undefined));
  };
  const timer = setInterval(flushSoon, opts.flushIntervalMs ?? 2000);
  timer.unref();

  /** Verify the visitor's verdict from a Cookie header. Null when absent, forged, expired or another session's. */
  const readVerdict = (cookieHeader: string | null | undefined) => readVerdictFrom(secret, opts.site, cookieHeader);

  function record(req: ReguardRequest, res: ServerResponse, started: number, bytes: () => number): void {
    try {
      const h = req.headers;
      const sid = cookieValue(header(h, "cookie"), SESSION_COOKIE);
      const url = req.originalUrl ?? req.url ?? "/";
      const secure = secureRequest(req);
      const pace = PACED.get(req);
      if (!sid && !opts.includeSessionless && !pace) {
        // Requests without a session can only be grouped by the visitor's address: with addresses
        // "off" there is nothing to group them by, so they are not sent at all.
        if (opts.watchSessionless === false || collect.addresses === "off") return;
        const watch = watchworthy({
          userAgent: header(h, "user-agent") ?? "",
          acceptLanguage: header(h, "accept-language"),
          accept: header(h, "accept"),
          secFetchMode: header(h, "sec-fetch-mode"),
          secChUa: header(h, "sec-ch-ua"),
          secure,
          path: url.split("?")[0] ?? url,
          status: res.statusCode,
        });
        if (!watch) return;
      }
      // Without a session the collector groups requests per visitor: a keyed hash of the address
      // (none at all when the site keeps addresses to itself).
      const address = addressOf(req);
      const visitor = !sid && address && collect.addresses !== "off" ? visitorHash(secret, address) : undefined;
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
      });
      // Going faster than a person: Reguard judges now, not at the next tick.
      if (pace) flushSoon();
    } catch (e) {
      onError(e);
    }
  }

  /** Count response bytes and queue a summary once the response has finished. */
  function track(req: ReguardRequest, res: ServerResponse): void {
    const started = Date.now();
    const path = (req.originalUrl ?? req.url ?? "/").split("?")[0] ?? "/";
    if (!forward || path.startsWith(`${prefix}/`) || skipped(path) || opts.ignore?.(path)) return;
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

  /** Connect/Express middleware: `req.reDetect` (and `req.reguard`) = verified verdict or null; summaries queued after the response. */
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
        const r = await doFetch(`${collector}${rest}`, { method: req.method, headers, body: body ? toArrayBuffer(body) : undefined, redirect: "manual" });
        res.statusCode = r.status;
        r.headers.forEach((v, k) => {
          if (!["content-encoding", "content-length", "transfer-encoding", "connection"].includes(k)) res.setHeader(k, v);
        });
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
