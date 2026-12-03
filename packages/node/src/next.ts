/**
 * reguard/next: Reguard for Next.js. Runtime-neutral (no node: imports), so it also runs
 * in middleware and on the edge runtime.
 *
 *   // next.config.js
 *   import { withReguard } from "reguard/next";
 *   export default withReguard({ ...yourConfig });
 *
 *   // app/layout.tsx
 *   import Script from "next/script";
 *   import { reguardScriptProps } from "reguard/next";
 *   <Script {...reguardScriptProps()} />
 *   // what Reguard receives: reguardScriptProps({ collect: { pages: "hashed", skip: ["/account/*"] } })
 *
 *   // anywhere on the server: route handler, server action, middleware
 *   const verdict = await reguardVerdict(request);
 *
 *   // middleware.ts: answer flagged visitors with 429, like reguard({ block: true }) in Express
 *   export const middleware = reguardMiddleware({ block: true });
 */
import {
  Allowance,
  BENIGN_TOOL_FAMILIES,
  type CollectOptions,
  collectAttributes,
  isSpeculativeHeaders,
  parseSiteKey,
  requestKind,
  resolveCollect,
  toolOf,
} from "@re-detect/shared";
import {
  BLOCK_HTML,
  BLOCK_JSON,
  BLOCK_RETRY_AFTER,
  type BlockOption,
  blockConfig,
  collectorBase,
  envValue,
  isReguardPath,
  PACE_JSON,
  PACE_RETRY_AFTER,
  readVerdictFrom,
  type Verdict,
  wantsPage,
} from "./core.js";

export type { BlockOption, Verdict } from "./core.js";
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
type ConfigObject = { rewrites?: () => Rewrites | Promise<Rewrites> } & Record<string, unknown>;

/**
 * Adds the rewrite that serves /_s/* from Reguard, first-party, ahead of your own routes. Keeps your
 * rewrites in whichever shape they come (none, an array, or beforeFiles/afterFiles/fallback), and
 * takes a config object or a config function. Typed loosely on purpose: it returns what it is given.
 */
export function withReguard<T extends object>(config: T, options: { collector?: string } = {}): T {
  // basePath: false so /_s/* is matched at the root, where the script tag points, even with a basePath.
  const rule: Rewrite = { source: "/_s/:path*", destination: `${collectorBase(options.collector ?? envValue("REGUARD_COLLECTOR"))}/_s/:path*`, basePath: false };
  const apply = (cfg: ConfigObject): ConfigObject => ({
    ...cfg,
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
export async function reguardVerdict(request: { headers: { get(name: string): string | null } }, options: { key?: string } = {}): Promise<Verdict | null> {
  const parsed = parseSiteKey(options.key ?? envValue("REGUARD_KEY"));
  if (!parsed?.site) return null;
  return readVerdictFrom(parsed.secret, parsed.site, request.headers.get("cookie"));
}

let warned = false;
const warnedCollect = new Set<string>();

export type ReguardScriptProps = { src: string; async: true; referrerPolicy: "origin" } & { [attr: `data-${string}`]: string };

/**
 * Props for `<Script>`: the site id comes from REGUARD_KEY on the server; the secret never leaves it.
 * `collect` chooses what Reguard receives from the browser (pages, addresses, behavior, skip; see
 * the integration guide). The script asks for the origin-only Referer, so the page's own address
 * never rides along on its requests through the /_s rewrite.
 */
export function reguardScriptProps(options: { key?: string; collect?: Omit<CollectOptions, "requests"> } = {}): ReguardScriptProps {
  const site = parseSiteKey(options.key ?? envValue("REGUARD_KEY"))?.site;
  if (!site && !warned) {
    warned = true;
    console.warn("[reguard] REGUARD_KEY is not set (or has no site id); the script will load but not start.");
  }
  const collect = resolveCollect(options.collect, (m) => {
    if (warnedCollect.has(m)) return;
    warnedCollect.add(m);
    console.warn(`[reguard] ${m}`);
  });
  return { src: "/_s/sdk.js", async: true, referrerPolicy: "origin", ...(site ? { "data-site": site } : {}), ...collectAttributes(collect) };
}

/**
 * Next.js middleware (edge or Node runtime) that answers flagged visitors itself, like
 * `reguard({ block: true })` in Express: status 429 (or `status`) with Retry-After, a short page for
 * page loads and JSON otherwise. `block: true` acts on any claim; `{ labels }` narrows it. Reguard's
 * own /_s/* is never blocked. Everyone else gets `undefined`, so Next carries on.
 *
 * With `block` it also paces pages for clients that don't present as a browser (`block.pace`; each
 * edge instance counts on its own) and denies source maps (`sourceMaps`, default "deny" with
 * `block`): keep `*.map` in your middleware matcher for that.
 */
export function reguardMiddleware(options: { block?: BlockOption; key?: string; sourceMaps?: "deny" | "allow" } = {}): (request: Request) => Promise<Response | undefined> {
  const block = blockConfig(options.block);
  const denyMaps = (options.sourceMaps ?? (block ? "deny" : "allow")) === "deny";
  const pace = block?.pace;
  const pages = pace ? new Allowance(pace.documents.burst, pace.documents.perSecond / 1000, 50_000) : undefined;
  return async (request) => {
    const path = new URL(request.url).pathname;
    if (isReguardPath(path)) return undefined;
    if (denyMaps && /\.map$/i.test(path)) return new Response(null, { status: 404, headers: { "cache-control": "no-store" } });
    if (!block) return undefined;
    const get = (n: string) => request.headers.get(n) ?? undefined;
    // Browsers send Sec-Fetch-*: never paced by address (offices, carriers). Search crawlers aren't either.
    if (pages && get("sec-fetch-dest") === undefined && (request.method === "GET" || request.method === "HEAD")) {
      const tool = toolOf(get("user-agent"));
      const address = get("x-forwarded-for")?.split(",")[0]?.trim() || get("x-real-ip") || "";
      if (!(tool && BENIGN_TOOL_FAMILIES.has(tool.family)) && address && requestKind(path) === "document" && !isSpeculativeHeaders(get) && !pages.take(address)) {
        return new Response(PACE_JSON, { status: 429, headers: { "content-type": "application/json", "retry-after": PACE_RETRY_AFTER, "cache-control": "no-store" } });
      }
    }
    const verdict = await reguardVerdict(request, { key: options.key });
    if (!verdict?.flagged({ labels: block.labels, minStage: block.minStage })) return undefined;
    const page = wantsPage((n) => request.headers.get(n));
    return new Response(page ? BLOCK_HTML : BLOCK_JSON, {
      status: block.status,
      headers: {
        "content-type": page ? "text/html; charset=utf-8" : "application/json",
        "retry-after": BLOCK_RETRY_AFTER,
        "cache-control": "no-store",
      },
    });
  };
}
