/**
 * Reverse-engineering and extraction tools, recognized from the requests they send. Shared by the
 * Reguard's collector and a site's own server (packages/node), so both decide the same way which
 * cookieless traffic is worth watching. Everything here is evidence only: user agents are
 * trivially spoofed, so a tool match never claims anything on its own.
 * Fingerprints were captured from the tools themselves.
 */

export type ToolFamily =
  /** Path fuzzers and vulnerability scanners: ffuf, feroxbuster, gobuster, nikto, sqlmap, nuclei, ... */
  | "scanner"
  /** Link-following crawlers and spiders: katana, gospider, colly, scrapy, crawl4ai, ... */
  | "crawler"
  /** Whole-site copiers: HTTrack, wget --mirror, website downloaders. */
  | "cloner"
  /** Declared AI crawlers and fetchers (training, search, agents). */
  | "ai_crawler"
  /** Generic HTTP libraries and command-line clients: requests, Go net/http, curl, node fetch, ... */
  | "http_library"
  /** A browser that says it is headless. */
  | "headless_browser"
  /** Search engines and link-preview bots: wanted by most sites, never evidence by themselves. */
  | "search_bot"
  /** Uptime and synthetic monitors. */
  | "monitor";

export interface ToolMatch {
  family: ToolFamily;
  tool: string;
}

/** Families a site normally wants. They are recognized so they are left alone, never flagged. */
export const BENIGN_TOOL_FAMILIES: ReadonlySet<ToolFamily> = new Set(["search_bot", "monitor"]);

// Order matters: specific tools before the generic library patterns they are built on.
const TOOLS: Array<[RegExp, ToolFamily, string]> = [
  // Scanners and fuzzers (captured: ffuf sends "Fuzz Faster U Fool v2.x").
  [/fuzz faster u fool/i, "scanner", "ffuf"],
  [/^feroxbuster\//i, "scanner", "feroxbuster"],
  [/^gobuster\//i, "scanner", "gobuster"],
  [/\bnikto\b/i, "scanner", "nikto"],
  [/^sqlmap\//i, "scanner", "sqlmap"],
  [/wpscan/i, "scanner", "wpscan"],
  [/nuclei/i, "scanner", "nuclei"],
  [/dirbuster|\bdirb\b|wfuzz|\bdirsearch\b/i, "scanner", "dirbuster"],
  [/xnlinkfinder/i, "scanner", "xnlinkfinder"],
  [/zgrab|masscan|nmap scripting engine|nessus|qualys|acunetix|netsparker|burp ?suite|owasp ?zap|zaproxy|arachni|w3af|whatweb|wappalyzer/i, "scanner", "scanner"],
  // Site copiers.
  [/httrack/i, "cloner", "httrack"],
  [/^wget\//i, "cloner", "wget"],
  [/website ?(?:copier|downloader|ripper)|sitesucker|webcopy|teleport ?pro|offline ?explorer|webzip|pagenest/i, "cloner", "site-copier"],
  // Crawlers and spiders.
  [/katana/i, "crawler", "katana"],
  [/gospider/i, "crawler", "gospider"],
  [/hakrawler/i, "crawler", "hakrawler"],
  [/colly/i, "crawler", "colly"],
  [/^scrapy\//i, "crawler", "scrapy"],
  [/crawl4ai/i, "crawler", "crawl4ai"],
  // Declared AI crawlers and agents.
  [/firecrawl/i, "ai_crawler", "firecrawl"],
  [
    /gptbot|chatgpt-user|oai-searchbot|claudebot|claude-user|claude-searchbot|anthropic-ai|perplexitybot|perplexity-user|\bccbot\b|bytespider|amazonbot|meta-external(?:agent|fetcher)|applebot-extended|cohere-ai|diffbot|youbot|imagesiftbot|timpibot|omgili|ai2bot|duckassistbot|mistralai-user|novaact/i,
    "ai_crawler",
    "ai-crawler",
  ],
  // Search engines, link previews, monitors.
  [
    /googlebot|google-inspectiontool|bingbot|duckduckbot|baiduspider|yandex(?:bot)?\/|applebot\/|slurp|slackbot|twitterbot|facebookexternalhit|linkedinbot|discordbot|telegrambot|whatsapp|pinterestbot|embedly|redditbot|skypeuripreview|iframely|ahrefsbot|mj12bot|dotbot|petalbot|seznambot|qwantify|mojeek|coccocbot|yeti\/|naverbot/i,
    "search_bot",
    "search-or-preview-bot",
  ],
  [/uptimerobot|pingdom|statuscake|datadog|newrelic|site24x7|better ?uptime|betterstack|checkly|freshping|hetrixtools|uptime-kuma/i, "monitor", "uptime-monitor"],
  // Site audits a site's owner runs on their own site (SEO crawlers, link checkers, archives).
  [/screaming frog|sitebulb|deepcrawl|lumar|ahrefs(?:site)?audit|semrush|w3c_validator|w3c-checklink|ia_archiver|archive\.org_bot/i, "monitor", "site-audit"],
  // Error trackers fetch a site's scripts and source maps to symbolicate stack traces.
  [/\bsentry\/|rollbar|bugsnag|raygun|trackjs|honeybadger/i, "monitor", "error-tracker"],
  [/headlesschrome/i, "headless_browser", "headless-chrome"],
  // Generic HTTP libraries and CLIs (captured: sourcemapper sends "Go-http-client/1.1").
  [
    /^(?:python-requests|python-urllib|python-httpx|aiohttp|httpx|curl\/|go-http-client|okhttp|java\/|apache-httpclient|libwww-perl|lwp::|ruby|faraday|node-fetch|undici|axios|got \(|node$|deno\/|bun\/|guzzlehttp|restsharp|postmanruntime|insomnia|k6\/|hey\/|apachebench|wrk|httpie)/i,
    "http_library",
    "http-library",
  ],
];

/** The tool a request's user agent names, if any. An empty user agent counts as a bare HTTP client. */
export function toolOf(userAgent: string | undefined): ToolMatch | undefined {
  const ua = (userAgent ?? "").trim();
  if (!ua) return { family: "http_library", tool: "no-user-agent" };
  for (const [re, family, tool] of TOOLS) if (re.test(ua)) return { family, tool };
  return undefined;
}

export interface BrowserHeaders {
  userAgent: string;
  acceptLanguage?: string;
  accept?: string;
  secFetchMode?: string;
  /** The Sec-CH-UA client hint (Chromium browsers send it to secure origins). */
  secChUa?: string;
  /** Whether the request reached a secure origin (HTTPS or localhost). Browsers send fetch metadata and
   * client hints only there; `false` turns those checks off, `undefined` assumes a secure origin. */
  secure?: boolean;
}

/**
 * Ways a request claiming to be a browser does not behave like one. Every current browser sends
 * Accept-Language; Chrome/Edge 90+, Firefox 90+ and Safari 17+ send fetch metadata (Sec-Fetch-*)
 * to secure origins; no browser puts runs of spaces in its headers; a Chromium browser's client
 * hints name the same version (and, headless or not, the same browser) as its user agent. HTTP
 * clients wearing a browser user agent miss some of these (captured: katana and hakrawler send no
 * Accept-Language, LinkFinder's user agent and Accept carry runs of spaces, crawl4ai's fixed user
 * agent disagrees with the client hints of the Chromium that actually runs). Old browsers on old
 * devices stay coherent: only fetch metadata depends on the version, and only for current ones.
 */
export function browserIncoherence(h: BrowserHeaders): string[] {
  const ua = h.userAgent ?? "";
  if (!/^Mozilla\/5\.0 \(/.test(ua) || toolOf(ua)) return [];
  const reasons: string[] = [];
  if (!h.acceptLanguage) reasons.push("no_accept_language");
  if (/ {2,}/.test(ua) || / {2,}/.test(h.accept ?? "")) reasons.push("header_whitespace");
  const chrome = /(?:Chrome|CriOS)\/(\d+)/.exec(ua);
  const firefox = /(?:Firefox|FxiOS)\/(\d+)/.exec(ua);
  const safari = /Version\/(\d+)[.\d]* (?:Mobile\/\w+ )?Safari\//.exec(ua);
  const version = Number(chrome?.[1] ?? firefox?.[1] ?? safari?.[1] ?? 0);
  const modern = (chrome && version >= 90) || (firefox && version >= 90) || (safari && version >= 17);
  if (h.secure !== false && modern && !h.secFetchMode) reasons.push("no_fetch_metadata");
  if (h.secure !== false && h.secChUa && chrome && !/CriOS/.test(ua)) {
    const hinted = /"Chromium";\s*v="(\d+)"/.exec(h.secChUa)?.[1];
    if (hinted && Number(hinted) !== Number(chrome[1])) reasons.push("client_hints_version_mismatch");
    if (/"HeadlessChrome"/.test(h.secChUa) && !/HeadlessChrome/.test(ua)) reasons.push("client_hints_headless_mismatch");
  }
  return reasons;
}

/**
 * Whether a request presents as a person's browser: a browser's user agent (not a tool's), the
 * fetch metadata every current browser sends to a secure origin (Sec-Fetch-Dest), and nothing
 * incoherent (Accept-Language present, client hints matching the user agent). A script that adds
 * one browser header doesn't pass. Such requests get to run the page and earn their own verdict:
 * pace and claims keyed by an address never apply to them.
 */
export function presentsAsBrowser(h: BrowserHeaders & { secFetchDest?: string }): boolean {
  const ua = h.userAgent ?? "";
  if (!/^Mozilla\/5\.0 \(/.test(ua) || !h.secFetchDest) return false;
  const tool = toolOf(ua);
  if (tool && tool.family !== "headless_browser") return false;
  return browserIncoherence(h).length === 0;
}

/**
 * Paths scanners and agents probe and normal browsing never requests. Matched on the path only;
 * the forced-browsing evidence needs several distinct families in one investigation.
 */
export const SENSITIVE_PATH =
  /^\/(\.env|\.git|\.svn|\.hg|\.DS_Store|\.aws|\.ssh|\.htaccess|\.htpasswd|web\.config|wp-admin|wp-login\.php|xmlrpc\.php|phpinfo|phpmyadmin|server-status|server-info|actuator|backup|dump\.sql|config\.(?:json|ya?ml|php|js)|swagger|openapi|api-docs|admin|debug|console)(?=$|[/.?#_-])/i;

export interface WatchInput extends BrowserHeaders {
  path: string;
  status?: number;
  /** What the site's server said about the path instead of sending it (pages "hashed" or "off"). */
  traits?: PathTraits;
}

/** Files crawlers read to find URLs (browsers never request them on their own). */
export const DISCOVERY_FILE =
  /^\/(?:robots\.txt|sitemap[\w-]*\.xml(?:\.gz)?|\.well-known\/security\.txt|security\.txt|humans\.txt|crossdomain\.xml|asset-manifest\.json|_next\/static\/[^/]+\/_buildManifest\.js)$/i;

/** Paths browsers request on their own (icons, manifests, DevTools' workspace probe): a 404 there is nobody's doing. */
const BROWSER_AUTOMATIC = /^\/(?:favicon\.ico|apple-touch-icon[\w.-]*\.png|browserconfig\.xml|site\.webmanifest|manifest\.json|\.well-known\/appspecific\/)/i;

/**
 * Should cookieless traffic like this be watched as a visitor investigation? Yes for named
 * non-benign tools, clients that only pretend to be browsers, scanner paths, discovery files,
 * source maps and not-found answers (fuzzing). Ordinary browsers without a session (a first page
 * view before the script runs, a visitor with the script blocked) are not.
 */
export function watchworthy(w: WatchInput): boolean {
  const tool = toolOf(w.userAgent);
  // A headless browser runs the page like any browser: the SDK's own probes judge it.
  if (tool && tool.family !== "headless_browser") return !BENIGN_TOOL_FAMILIES.has(tool.family);
  if (browserIncoherence(w).length) return true;
  const t = w.traits ?? pathTraits(w.path);
  if (t.family || t.discovery || t.map) return true;
  if (t.auto) return false;
  return w.status === 404 || w.status === 405 || w.status === 410;
}

export type RequestKind = "document" | "api" | "rsc" | "static";

/**
 * What a request's path says without the path itself. Sent by a site's server in place of the path
 * when the site keeps its addresses to itself (`collect.pages` "hashed" or "off"), and computed by
 * the collector from the path otherwise, so both judge a request the same way. Only well-known
 * names ever appear: scanner targets and the files crawlers read, never the site's own pages.
 */
export interface PathTraits {
  kind: RequestKind;
  /** A well-known scanner target (/.env, /.git, wp-admin, admin, …), by its family. */
  family?: string;
  /** A file crawlers read to find URLs (robots.txt, sitemaps, security.txt), by its standard path. */
  discovery?: string;
  /** A path browsers request on their own (favicon, manifest). */
  auto?: true;
  /** A source map. */
  map?: true;
  /** A script file. */
  script?: true;
  /** A long run of random hex: wildcard calibration (ffuf -ac, feroxbuster), git object dumps. */
  random?: true;
}

/** Page, API call, React Server Components payload or file, from the path, query and the `rsc` header. */
export function requestKind(url: string, rsc = false): RequestKind {
  const path = url.split("?")[0] ?? url;
  if (rsc || url.includes("_rsc=")) return "rsc";
  if (path.startsWith("/api/")) return "api";
  if (/\.(?:html?|php|aspx?|jsp)$/i.test(path)) return "document"; // pages served with an extension are pages too
  if (/\.[a-z0-9]{1,6}$/i.test(path) || path.startsWith("/_next/")) return "static";
  return "document";
}

export function pathTraits(url: string, rsc = false): PathTraits {
  const path = url.split("?")[0] ?? url;
  const t: PathTraits = { kind: requestKind(url, rsc) };
  const fam = SENSITIVE_PATH.exec(path)?.[1]?.toLowerCase();
  // Families, not paths: four /admin pages are one family; a scanner tries many.
  if (fam) t.family = fam.startsWith(".") ? fam : fam.replace(/\..*$/, "");
  if (DISCOVERY_FILE.test(path)) t.discovery = path.toLowerCase();
  if (BROWSER_AUTOMATIC.test(path)) t.auto = true;
  if (/\.map$/i.test(path)) t.map = true;
  if (/\.(?:m?js|cjs)$/i.test(path)) t.script = true;
  if (/[0-9a-f]{32,}/i.test(path)) t.random = true;
  return t;
}

const KINDS: ReadonlySet<string> = new Set(["document", "api", "rsc", "static"]);

/** Traits from the wire, kept only when well-formed (a discovery path must be one of the known files). */
export function parsePathTraits(v: unknown): PathTraits | undefined {
  if (!v || typeof v !== "object") return undefined;
  const r = v as Record<string, unknown>;
  if (!KINDS.has(r.kind as string)) return undefined;
  const t: PathTraits = { kind: r.kind as RequestKind };
  if (typeof r.family === "string" && /^[\w.-]{1,32}$/.test(r.family)) t.family = r.family.toLowerCase();
  if (typeof r.discovery === "string" && DISCOVERY_FILE.test(r.discovery)) t.discovery = r.discovery.toLowerCase();
  for (const k of ["auto", "map", "script", "random"] as const) if (r[k] === true) t[k] = true;
  return t;
}
