/**
 * What the server side may learn about one request/response without keeping its values. Shared by
 * the collector (when it proxies a site) and by @re-detect/node (inside a site's own server), so
 * raw parameter and body values never leave the process that saw them: each value is reduced to a
 * keyed hash (to count distinct values), a coarse shape, and a few probe flags.
 *
 * Whether a flagged value counts as probing is decided later, against what that parameter normally
 * receives on that site (by Reguard's collector): an injection string in a parameter that always
 * carries ids is a probe; the same string in a chat message on a site about coding is not.
 */

export type Shape = "empty" | "int" | "decimal" | "bool" | "uuid" | "hex" | "slug" | "word" | "email" | "text" | "json";
export type Boundary = "neg" | "zero" | "overflow";

export interface ParamDescription {
  /** Keyed hash of name=value (per site): equal values hash equally, nothing else is recoverable. */
  h: string;
  shape: Shape;
  /** The value carries an injection, traversal, template or markup marker. */
  strong?: true;
  /** Integer-shaped boundary value: negative, zero, or overflow-sized. */
  boundary?: Boundary;
}

export interface ExchangeDescription {
  method: string;
  /** Path with ids normalized (`/api/rounds/123/turn` → `/api/rounds/:n/turn`). */
  endpoint: string;
  /** Keyed hash of the raw path: distinct items fetched, even when endpoints normalize to one. */
  item?: string;
  /** Query parameters and top-level body fields. */
  params: Record<string, ParamDescription>;
  requestBytes: number;
  status: number;
  responseBytes: number;
  /** Length of the top-level JSON array in the response (or of its first array field). */
  listLength: number | null;
  /** Pagination parameter (page/offset/cursor/after/skip) present and numeric. */
  pageValue: number | null;
}

/**
 * Framework cache-busters and routing parameters: unique on every request by design (Next.js
 * `_rsc`, jQuery `_`, generic `cb`/`ts`/`v`), so their values say nothing about the visitor.
 */
export const IGNORED_PARAMS = new Set(["_rsc", "_", "cb", "ts", "t", "_t", "v", "nocache", "__nextDataReq", "__nextLocale"]);
const PAGE_KEYS = new Set(["page", "p", "offset", "skip", "start", "cursor", "after", "from"]);

const STRONG: RegExp[] = [
  /['"`]\s*(?:or|and|union|select|order\s+by|--|#|;|\))/i, // breaking out of a quoted string
  /\bunion\s+(?:all\s+)?select\b|\bsleep\s*\(|\bbenchmark\s*\(|\bwaitfor\s+delay\b|\bxp_cmdshell\b/i,
  /\.\.[/\\]/, // traversal
  /\$\{[^}]*\}|\{\{[^}]*\}\}|<%[\s\S]*%>/, // template injection
  /<\s*\/?\s*(?:script|iframe|svg|img)\b|javascript:|\bon(?:error|load)\s*=/i, // markup injection
  /%[0-9a-f]{2}/i, // still percent-encoded after decoding: double encoding
  /\u0000/, // null byte
];

/** Path with id-like segments masked: numbers, UUIDs, hex, emails, long opaque tokens. */
export function normalizeEndpoint(path: string): string {
  return path
    .split("/")
    .map((seg) =>
      /^\d+$/.test(seg)
        ? ":n"
        : /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)
          ? ":uuid"
          : /^[0-9a-f]{16,}$/i.test(seg)
            ? ":hex"
            : /@|%40/i.test(seg)
              ? ":email"
              : /^(?=(?:.*\d){2})(?=(?:.*[a-z]){2})[a-z0-9_-]{16,}$/i.test(seg)
                ? ":id"
                : seg,
    )
    .join("/");
}

/** A URL as it may leave a site's server: masked path, parameter names, no values. */
export function privateUrl(url: string): string {
  const [path = "/", query] = url.split("?");
  const names = query ? [...new Set(new URLSearchParams(query).keys())] : [];
  return normalizeEndpoint(path) + (names.length ? `?${names.map((n) => `${n}=`).join("&")}` : "");
}

export function shapeOf(v: string): Shape {
  if (v === "") return "empty";
  if (/^-?\d+$/.test(v)) return "int";
  if (/^-?\d*\.\d+$/.test(v)) return "decimal";
  if (/^(?:true|false)$/i.test(v)) return "bool";
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v)) return "uuid";
  if (/^[0-9a-f]{16,}$/i.test(v)) return "hex";
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) return "email";
  if (/^[a-z0-9]+(?:[-_.][a-z0-9]+)+$/i.test(v)) return "slug";
  if (/^[\p{L}\p{N}]+$/u.test(v)) return "word";
  return "text";
}

export function strongMarker(v: string): boolean {
  return STRONG.some((re) => re.test(v));
}

export function boundaryOf(v: string): Boundary | undefined {
  if (!/^-?\d+$/.test(v)) return undefined;
  if (/^-?0+$/.test(v)) return "zero";
  if (v.startsWith("-")) return "neg";
  if (v.length >= 10) return "overflow";
  return undefined;
}

export interface ExchangeInput {
  method: string;
  /** Path and query, as requested. */
  url: string;
  requestContentType?: string;
  /** Request body as text (first 64 KB is plenty); empty when there is none. */
  requestBody?: string;
  requestBytes: number;
  status: number;
  responseContentType?: string;
  /** First bytes of the response as text, for its list length only; never stored. */
  responseHead?: string;
  responseBytes: number;
}

/** `hash(name=value)` must be a keyed hash (HMAC with a per-site key). */
export function describeExchange(hash: (s: string) => string, x: ExchangeInput): ExchangeDescription {
  const [path = "/", query = ""] = x.url.split("?");
  const params: Record<string, ParamDescription> = {};
  let pageValue: number | null = null;
  const add = (name: string, value: string, shape: Shape = shapeOf(value), scanned = true) => {
    const p: ParamDescription = { h: hash(`${name}=${value}`), shape };
    if (scanned) {
      if (strongMarker(value)) p.strong = true;
      const b = boundaryOf(value);
      if (b) p.boundary = b;
    }
    params[name] = p;
    const bare = name.replace(/^body\./, "").toLowerCase();
    if (PAGE_KEYS.has(bare) && /^\d+$/.test(value)) pageValue = Number(value);
  };
  for (const [k, v] of new URLSearchParams(query)) if (!IGNORED_PARAMS.has(k)) add(k, v);
  const body = x.requestBody ?? "";
  const ct = (x.requestContentType ?? "").toLowerCase();
  if (body) {
    try {
      if (ct.includes("json")) {
        const parsed = JSON.parse(body) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
            const name = `body.${k}`;
            // Only strings and numbers are scanned: booleans, nulls and nested structures are the
            // app's own encoding, not something a person typed or a prober chose.
            if (typeof v === "string") add(name, v);
            else if (typeof v === "number") add(name, String(v));
            else if (typeof v === "boolean") add(name, String(v), "bool", false);
            else if (v === null) add(name, "null", "empty", false);
            else add(name, JSON.stringify(v).slice(0, 256), "json", false);
          }
        }
      } else if (ct.includes("x-www-form-urlencoded")) {
        for (const [k, v] of new URLSearchParams(body)) add(`body.${k}`, v);
      }
    } catch {
      /* unparseable body: sizes only */
    }
  }
  let listLength: number | null = null;
  const head = x.responseHead ?? "";
  if ((x.responseContentType ?? "").includes("json") && head) {
    try {
      const parsed = JSON.parse(head) as unknown;
      if (Array.isArray(parsed)) listLength = parsed.length;
      else if (parsed && typeof parsed === "object") {
        const firstArray = Object.values(parsed as Record<string, unknown>).find(Array.isArray);
        if (firstArray) listLength = (firstArray as unknown[]).length;
      }
    } catch {
      /* truncated or non-JSON head */
    }
  }
  return {
    method: x.method,
    endpoint: normalizeEndpoint(path),
    item: hash(`path:${path}`),
    params,
    requestBytes: x.requestBytes,
    status: x.status,
    responseBytes: x.responseBytes,
    listLength,
    pageValue,
  };
}

/** Requests worth describing: APIs, RSC payloads, JSON, form posts. Pages and assets are counted elsewhere. */
export function isApiLike(url: string, responseContentType: string, requestBytes: number): boolean {
  const ct = responseContentType.toLowerCase();
  return url.startsWith("/api/") || url.includes("_rsc=") || ct.includes("json") || ct.includes("x-component") || requestBytes > 0;
}

/** Requests the browser or framework issued on speculation (router prefetch, prerender), not the visitor. */
export function isSpeculativeHeaders(get: (name: string) => string | undefined): boolean {
  return get("next-router-prefetch") !== undefined || /prefetch|prerender/i.test(get("sec-purpose") ?? get("purpose") ?? "");
}
