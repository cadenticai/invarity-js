/**
 * reguard/next: Reguard for Next.js. Runtime-neutral (no node: imports), so it also runs in
 * middleware and on the edge runtime. Built on reguard/fetch.
 *
 *   // middleware.ts (proxy.ts on Next 16): serves /_s/* (the script and its reports) from Reguard,
 *   // first-party, and answers flagged visitors with { block: true }
 *   export const middleware = reguardMiddleware();
 *
 *   // app/layout.tsx (App Router), or pages/_document.tsx (Pages Router)
 *   import Script from "next/script";
 *   import { reguardScriptProps } from "reguard/next";
 *   <Script {...reguardScriptProps()} />
 *
 *   // next.config.js: the site id for pages rendered where REGUARD_KEY isn't (build, browser)
 *   export default withReguard({ ...yourConfig });
 *
 *   // anywhere on the server: route handler, server action, middleware
 *   const verdict = await reguardVerdict(request);
 */
import { type CollectOptions, collectAttributes, parseSiteKey, resolveCollect } from "@re-detect/shared";
import { checkBlock, checkCollect, checkCookieDomain, type ClientIpOption, type LoggerLike, ReguardConfigError } from "./config.js";
import { envValue, isReguardPath, readVerdictFrom, type Verdict } from "./core.js";
import { type FetchBlockOptions, reguardFetch } from "./fetch.js";

export type { Decision, Verdict, VerdictSource } from "./core.js";
export type { FetchBlockOptions as BlockOptions } from "./fetch.js";
export { type BlockReason, ReguardConfigError } from "./config.js";
export {
  type EventsPage,
  type ReguardApiOptions,
  type ReguardEvent,
  type ReguardEventType,
  type VisitorStatus,
  ReguardApiError,
  ReguardWebhookError,
  reguardApi,
  verifyWebhook,
} from "./api.js";
export type { AddressesMode, CollectOptions, Label, PagesMode, Stage, VerdictClaim } from "@re-detect/shared";

type ConfigObject = { env?: Record<string, string> } & Record<string, unknown>;

const SITE_ID = /^[\w.-]{1,64}$/;

/**
 * Makes the site id (public: it is in the script tag anyway) available as NEXT_PUBLIC_REGUARD_SITE,
 * so `reguardScriptProps()` works in pages rendered where REGUARD_KEY isn't: prerendered at build
 * time, or in components that also render in the browser. The id comes from `site`, else from
 * REGUARD_KEY when the build has it. Takes a config object or function.
 *
 * Earlier releases also routed /_s/* here with a rewrite; reguardMiddleware() serves it now, so the
 * visitor's sign-in cookies and headers stay on your server and the collector address is read at
 * run time.
 */
export function withReguard<T extends object>(config: T, options: { key?: string; site?: string } = {}): T {
  if ((options as Record<string, unknown>).collector !== undefined)
    throw new ReguardConfigError("collector", "removed_option", "was removed from withReguard: reguardMiddleware() serves /_s/* and reads REGUARD_COLLECTOR at run time");
  if (options.site !== undefined && (typeof options.site !== "string" || !SITE_ID.test(options.site)))
    throw new ReguardConfigError("site", "invalid_value", "must be your site id (on your dashboard), e.g. \"shop-example-com\"");
  const site = options.site ?? parseSiteKey((options.key ?? envValue("REGUARD_KEY"))?.trim())?.site;
  const apply = (cfg: ConfigObject): ConfigObject => (site ? { ...cfg, env: { ...(cfg.env ?? {}), NEXT_PUBLIC_REGUARD_SITE: site } } : cfg);
  if (typeof config === "function") {
    const fn = config as unknown as (...args: unknown[]) => ConfigObject | Promise<ConfigObject>;
    return (async (...args: unknown[]) => apply(await fn(...args))) as unknown as T;
  }
  return apply(config as unknown as ConfigObject) as unknown as T;
}

/** The visitor's verified verdict from a Request or NextRequest (null when there is none). */
export async function reguardVerdict(request: { headers: { get(name: string): string | null } }, options: { key?: string; previousKey?: string } = {}): Promise<Verdict | null> {
  const cookie = request.headers.get("cookie");
  const parsed = parseSiteKey((options.key ?? envValue("REGUARD_KEY"))?.trim());
  if (!parsed?.site) return null;
  const v = await readVerdictFrom(parsed.secret, parsed.site, cookie);
  if (v) return v;
  const prev = parseSiteKey((options.previousKey ?? envValue("REGUARD_KEY_PREVIOUS"))?.trim());
  return prev?.site === parsed.site ? readVerdictFrom(prev.secret, prev.site, cookie) : null;
}

/**
 * NEXT_PUBLIC_REGUARD_SITE (set by withReguard). Written out literally so Next.js inlines it into
 * browser code; outside Next (no `process`), undefined.
 */
function publicSite(): string | undefined {
  try {
    return process.env.NEXT_PUBLIC_REGUARD_SITE || undefined;
  } catch {
    return undefined;
  }
}

let warned = false;

export type ReguardScriptProps = { src: string; async: true; referrerPolicy: "origin"; nonce?: string } & { [attr: `data-${string}`]: string };

/**
 * Props for `<Script>`. The site id comes from REGUARD_KEY on the server (the secret never leaves
 * it), or from NEXT_PUBLIC_REGUARD_SITE (set by withReguard) where the key isn't available.
 * `collect` chooses what Reguard receives from the browser; `nonce` for a nonce-based CSP;
 * `cookieDomain` to share verdicts with sibling hosts (api.example.com). The script asks for the
 * origin-only Referer, so the page's own address never rides along on its requests.
 */
export function reguardScriptProps(options: { key?: string; collect?: Omit<CollectOptions, "requests">; nonce?: string; cookieDomain?: string } = {}): ReguardScriptProps {
  const site = parseSiteKey((options.key ?? envValue("REGUARD_KEY"))?.trim())?.site ?? publicSite();
  if (!site && !warned) {
    warned = true;
    console.warn(
      "[reguard] No site id for the script tag: REGUARD_KEY isn't set here and NEXT_PUBLIC_REGUARD_SITE isn't either, so the script won't start on this page. " +
        "For pages rendered at build time, set NEXT_PUBLIC_REGUARD_SITE to your site id (it's public; your dashboard shows it), or pass it to withReguard({ ... }, { site }).",
    );
  }
  // Mistakes throw while developing; in production a render never fails over them (one warning, defaults).
  const production = envValue("NODE_ENV") === "production";
  // `requests` is about your server's summaries, which the script tag doesn't send: it belongs to reguardMiddleware.
  if (!production && options.collect && (options.collect as Record<string, unknown>).requests !== undefined)
    throw new ReguardConfigError("collect.requests", "unknown_option", "isn't an option of reguardScriptProps (the script sends no request summaries): pass it to reguardMiddleware");
  const collect = production ? resolveCollect(options.collect, (m) => console.warn(`[reguard] ${m}`)) : checkCollect(options.collect);
  const cookieDomain = production ? (typeof options.cookieDomain === "string" ? options.cookieDomain.replace(/^\./, "").toLowerCase() : undefined) : checkCookieDomain(options.cookieDomain);
  return {
    src: "/_s/sdk.js",
    async: true,
    referrerPolicy: "origin",
    ...(options.nonce ? { nonce: options.nonce } : {}),
    ...(site ? { "data-site": site } : {}),
    ...collectAttributes(collect),
    ...(cookieDomain ? { "data-cookie-domain": cookieDomain } : {}),
  };
}

export interface ReguardMiddlewareOptions {
  block?: boolean | FetchBlockOptions;
  key?: string;
  previousKey?: string;
  /** Where /_s/* goes (default https://api.reguard.site, or REGUARD_COLLECTOR), read at run time. */
  collector?: string;
  /** What Reguard receives from your server: `requests: false` sends nothing but the script's traffic. */
  collect?: CollectOptions;
  /** Paths Reguard leaves alone entirely (health checks, webhooks). */
  ignore?: string[];
  sourceMaps?: "deny" | "allow";
  clientIp?: ClientIpOption<Request>;
  timeoutMs?: number;
  debug?: boolean;
  logger?: LoggerLike | false;
}

const MIDDLEWARE_OPTIONS = ["block", "key", "previousKey", "collector", "collect", "ignore", "sourceMaps", "clientIp", "timeoutMs", "debug", "logger"];

/**
 * Next.js middleware (edge or Node runtime). It serves /_s/* (the script and its reports) from
 * Reguard, first-party: the visitor's cookies other than Reguard's own, Authorization, the full
 * referrer and address or location headers stay on your server, and the visitor's address goes as a
 * keyed hash. Keep /_s/:path* in your matcher.
 *
 * With `block` it answers blocked visitors itself, like `reguard({ block: true })` in Express:
 * Reguard's default answer (or `block.respond`'s), with `block.dryRun`, `block.allow` and
 * `block.onBlock` as there. It also paces pages for clients that don't present as a browser (each
 * instance counts on its own) and denies source maps (keep `*.map` in your matcher for that).
 * `block.require` needs reguard() in a Node server and is refused here.
 *
 * Middleware never sees your response, so it reports what it can without one: what Reguard decided
 * (blocks, and what a dry run would have blocked, which the dashboard counts) and requests from
 * clients that don't present as a browser. Everyone else gets `undefined`, so Next carries on.
 */
export function reguardMiddleware(options: ReguardMiddlewareOptions = {}): (request: Request, event?: { waitUntil?(p: Promise<unknown>): void }) => Promise<Response | undefined> {
  for (const k of Object.keys(options))
    if (!MIDDLEWARE_OPTIONS.includes(k) && (options as Record<string, unknown>)[k] !== undefined)
      throw new ReguardConfigError(k, "unknown_option", "isn't an option of reguardMiddleware");
  checkBlock(options.block, "block", "fetch");
  const rg = reguardFetch(options);
  return async (request, event) => {
    const ctx = typeof event?.waitUntil === "function" ? { waitUntil: event.waitUntil.bind(event) } : undefined;
    const answered = await rg.handle(request, ctx);
    if (isReguardPath(new URL(request.url).pathname)) return answered; // the script and its reports
    rg.record(request, answered ?? null, ctx);
    return answered;
  };
}
