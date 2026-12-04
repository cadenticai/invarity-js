/**
 * reguard/next: Reguard for Next.js. Runtime-neutral (no node: imports), so it also runs in
 * middleware and on the edge runtime. Built on reguard/fetch.
 *
 *   // next.config.js
 *   import { withReguard } from "reguard/next";
 *   export default withReguard({ ...yourConfig });
 *
 *   // app/layout.tsx (App Router), or pages/_document.tsx (Pages Router)
 *   import Script from "next/script";
 *   import { reguardScriptProps } from "reguard/next";
 *   <Script {...reguardScriptProps()} />
 *
 *   // anywhere on the server: route handler, server action, middleware
 *   const verdict = await reguardVerdict(request);
 *
 *   // middleware.ts (proxy.ts on Next 16): answer flagged visitors, like reguard({ block: true })
 *   export const middleware = reguardMiddleware({ block: true });
 */
import { type CollectOptions, collectAttributes, parseSiteKey, resolveCollect } from "@re-detect/shared";
import { checkBlock, checkCollect, checkCookieDomain, type ClientIpOption, type LoggerLike, ReguardConfigError } from "./config.js";
import { collectorBase, envValue, isReguardPath, readVerdictFrom, type Verdict } from "./core.js";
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

interface Rewrite {
  source: string;
  destination: string;
  basePath?: false;
}
interface RewriteGroups {
  beforeFiles?: Rewrite[];
  afterFiles?: Rewrite[];
  fallback?: Rewrite[];
}
type Rewrites = Rewrite[] | RewriteGroups;
type ConfigObject = { rewrites?: () => Rewrites | Promise<Rewrites>; env?: Record<string, string> } & Record<string, unknown>;

/**
 * Adds the rewrite that serves /_s/* from Reguard, first-party, ahead of your own routes, and makes
 * the site id (public: it is in the script tag anyway) available to browser code as
 * NEXT_PUBLIC_REGUARD_SITE, so `reguardScriptProps()` works in components that also render in the
 * browser. Keeps your rewrites in whichever shape they come and takes a config object or function.
 */
export function withReguard<T extends object>(config: T, options: { collector?: string; key?: string } = {}): T {
  // basePath: false so /_s/* is matched at the root, where the script tag points, even with a basePath.
  const rule: Rewrite = { source: "/_s/:path*", destination: `${collectorBase(options.collector ?? envValue("REGUARD_COLLECTOR"))}/_s/:path*`, basePath: false };
  const site = parseSiteKey((options.key ?? envValue("REGUARD_KEY"))?.trim())?.site;
  const apply = (cfg: ConfigObject): ConfigObject => ({
    ...cfg,
    ...(site ? { env: { ...(cfg.env ?? {}), NEXT_PUBLIC_REGUARD_SITE: site } } : {}),
    async rewrites(): Promise<RewriteGroups> {
      const mine = cfg.rewrites ? await cfg.rewrites() : undefined;
      if (!mine) return { beforeFiles: [rule], afterFiles: [], fallback: [] };
      if (Array.isArray(mine)) return { beforeFiles: [rule], afterFiles: mine, fallback: [] };
      return { ...mine, beforeFiles: [rule, ...(mine.beforeFiles ?? [])] };
    },
  });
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
    console.warn("[reguard] REGUARD_KEY is not set (and withReguard didn't provide NEXT_PUBLIC_REGUARD_SITE): the script will load but not start.");
  }
  // Mistakes throw while developing; in production a render never fails over them (one warning, defaults).
  const production = envValue("NODE_ENV") === "production";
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
  sourceMaps?: "deny" | "allow";
  clientIp?: ClientIpOption<Request>;
  debug?: boolean;
  logger?: LoggerLike | false;
}

/**
 * Next.js middleware (edge or Node runtime) that answers blocked visitors itself, like
 * `reguard({ block: true })` in Express: Reguard's default answer (or `block.respond`'s), with
 * `block.dryRun`, `block.allow` and `block.onBlock` as there. With `block` it also paces pages for
 * clients that don't present as a browser (each instance counts on its own) and denies source maps
 * (keep `*.map` in your matcher for that). Everyone else gets `undefined`, so Next carries on.
 * `block.require` needs reguard() in a Node server and is refused here.
 */
export function reguardMiddleware(options: ReguardMiddlewareOptions = {}): (request: Request) => Promise<Response | undefined> {
  for (const k of Object.keys(options))
    if (!["block", "key", "previousKey", "sourceMaps", "clientIp", "debug", "logger"].includes(k) && (options as Record<string, unknown>)[k] !== undefined)
      throw new ReguardConfigError(k, "unknown_option", "isn't an option of reguardMiddleware");
  checkBlock(options.block, "block", "fetch");
  const rg = reguardFetch({ ...options, collect: { requests: false } });
  return async (request) => {
    if (isReguardPath(new URL(request.url).pathname)) return undefined; // served by withReguard's rewrite
    return rg.handle(request);
  };
}
