/**
 * What a site lets Reguard receive: `collect` in reguard, in the SDK's `init()` and in the
 * script tag's data-* attributes. Every setting has a default; a value that isn't understood falls
 * back to its default with one warning, and nothing here ever throws into the host app.
 */
export type PagesMode = "masked" | "hashed" | "off";
export type AddressesMode = "hashed" | "off";

export interface CollectOptions {
  /**
   * Page and API addresses. "masked" (default): ids, emails and long tokens are replaced before
   * anything leaves. "hashed": only a keyed hash of each address and the kind of request. "off":
   * only the kind of request.
   */
  pages?: PagesMode;
  /** Visitor addresses. "hashed" (default): only as a keyed hash. "off": Reguard keeps none. */
  addresses?: AddressesMode;
  /** Click, key, scroll and pointer timings from the browser. Default true. */
  behavior?: boolean;
  /** Request summaries from your server (reguard only). Default true. */
  requests?: boolean;
  /** Pages Reguard never runs on or reports. `*` matches anything; "/account/*" also covers "/account". */
  skip?: string[];
}

export interface CollectSettings {
  pages: PagesMode;
  addresses: AddressesMode;
  behavior: boolean;
  requests: boolean;
  skip: string[];
}

/** The site's choices as the browser and the site's server report them, so reviewers know what was withheld. */
export interface CollectReport {
  pages: PagesMode;
  addresses: AddressesMode;
  behavior: boolean;
}

export const DEFAULT_COLLECT: Readonly<CollectSettings> = Object.freeze({ pages: "masked", addresses: "hashed", behavior: true, requests: true, skip: [] });

const PAGES: readonly string[] = ["masked", "hashed", "off"];
const ADDRESSES: readonly string[] = ["hashed", "off"];
// URL path characters, without the comma that separates patterns in data-skip.
const SKIP_PATTERN = /^\/[\w\-.~%!$&'()*+;=:@/]{0,199}$/;
const MAX_SKIP = 50;

/** true / false from a boolean or an attribute value ("on", "off", "true", "false", "1", "0", "yes", "no"). */
function flag(v: unknown): boolean | undefined {
  if (typeof v === "boolean") return v;
  if (typeof v !== "string") return undefined;
  const s = v.trim().toLowerCase();
  return s === "on" || s === "true" || s === "1" || s === "yes" ? true : s === "off" || s === "false" || s === "0" || s === "no" ? false : undefined;
}

/**
 * The settings `input` asks for. Anything unrecognized is reported through `warn` and replaced by its
 * default; unknown fields are ignored. `skip` takes an array or a comma-separated string.
 */
export function resolveCollect(input: unknown, warn: (message: string) => void = () => {}): CollectSettings {
  const out: CollectSettings = { ...DEFAULT_COLLECT, skip: [] };
  if (input === undefined || input === null) return out;
  if (typeof input !== "object" || Array.isArray(input)) {
    warn("collect should be an object; using the defaults");
    return out;
  }
  const c = input as Record<string, unknown>;
  const bad = (name: string, value: unknown, allowed: string) => warn(`collect.${name} = ${JSON.stringify(value)} isn't ${allowed}; using the default`);
  if (c.pages !== undefined) {
    if (PAGES.includes(c.pages as string)) out.pages = c.pages as PagesMode;
    else bad("pages", c.pages, '"masked", "hashed" or "off"');
  }
  if (c.addresses !== undefined) {
    if (ADDRESSES.includes(c.addresses as string)) out.addresses = c.addresses as AddressesMode;
    else bad("addresses", c.addresses, '"hashed" or "off"');
  }
  for (const name of ["behavior", "requests"] as const) {
    if (c[name] === undefined) continue;
    const v = flag(c[name]);
    if (v === undefined) bad(name, c[name], "true or false");
    else out[name] = v;
  }
  if (c.skip !== undefined) {
    const list = typeof c.skip === "string" ? c.skip.split(",") : Array.isArray(c.skip) ? c.skip : undefined;
    if (!list) bad("skip", c.skip, "a list of paths");
    else {
      for (const raw of list) {
        const p = typeof raw === "string" ? raw.trim() : raw;
        if (p === "") continue;
        if (typeof p === "string" && SKIP_PATTERN.test(p) && out.skip.length < MAX_SKIP) out.skip.push(p);
        else bad("skip", p, `a path that starts with "/" (at most ${MAX_SKIP} of them)`);
      }
    }
  }
  return out;
}

/**
 * A matcher for skip patterns: `*` matches any characters (slashes included), and a pattern ending in
 * "/*" also matches the path without it ("/account/*" covers "/account"). Query and fragment are ignored.
 * Exemptions (block.allow) match exactly; protections use protectionMatcher.
 */
export function skipMatcher(patterns: readonly string[], ignoreCase = false): (path: string) => boolean {
  if (!patterns.length) return () => false;
  const res = patterns.map((p) => {
    const tail = p.endsWith("/*");
    const body = (tail ? p.slice(0, -2) : p)
      .split("*")
      .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&"))
      .join(".*");
    return new RegExp(`^${body}${tail ? "(?:/.*)?" : ""}$`, ignoreCase ? "i" : "");
  });
  return (path) => {
    const p = path.split(/[?#]/)[0] ?? path;
    return res.some((re) => re.test(p));
  };
}

/**
 * A matcher for protections (require, collect.skip, ignore): as skipMatcher, ignoring case, since
 * routers that match paths case-insensitively (Express's default) serve /API/x as /api/x.
 */
export function protectionMatcher(patterns: readonly string[]): (path: string) => boolean {
  return skipMatcher(patterns, true);
}

/** The script tag's data-* attributes for the settings that differ from the defaults. */
export function collectAttributes(c: CollectSettings): Record<string, string> {
  const a: Record<string, string> = {};
  if (c.pages !== DEFAULT_COLLECT.pages) a["data-pages"] = c.pages;
  if (c.addresses !== DEFAULT_COLLECT.addresses) a["data-addresses"] = c.addresses;
  if (!c.behavior) a["data-behavior"] = "off";
  if (c.skip.length) a["data-skip"] = c.skip.join(",");
  return a;
}

export function collectReport(c: CollectSettings): CollectReport {
  return { pages: c.pages, addresses: c.addresses, behavior: c.behavior };
}

/** A report from the wire, kept only if every field is one of the known values. */
export function parseCollectReport(v: unknown): CollectReport | undefined {
  if (!v || typeof v !== "object") return undefined;
  const r = v as Record<string, unknown>;
  if (!PAGES.includes(r.pages as string) || !ADDRESSES.includes(r.addresses as string) || typeof r.behavior !== "boolean") return undefined;
  return { pages: r.pages as PagesMode, addresses: r.addresses as AddressesMode, behavior: r.behavior };
}
