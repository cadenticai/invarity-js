/**
 * The visitor's address, as a site's server can trust it. Runtime-neutral (no node: imports), shared
 * by the Node middleware and the fetch/edge helpers; the Python and Go SDKs implement the same rules
 * (checked against sdks/conformance/vectors.json).
 *
 * X-Forwarded-For is a list every proxy appends to, so only its right end can be trusted: anything to
 * the left of the last proxy you run was written by the client. "auto" therefore never takes the first
 * entry. In order, it uses:
 *   1. an address the web framework already resolved from its own proxy settings (Express with
 *      `trust proxy`, Fastify with `trustProxy`);
 *   2. the host's own client header when the host is known from the environment (Fly, Vercel,
 *      Railway, Netlify, App Engine, Cloudflare Workers);
 *   3. the chain [...X-Forwarded-For, connecting peer] read right to left. Each hop is skipped when it
 *      is one of yours (private, loopback, shared-network: load balancers, proxies, the cluster) or
 *      CloudFront's (its origin-facing ranges; CloudFront appends the address it saw, so the next entry
 *      left is that). A Cloudflare address ends the walk at `cf-connecting-ip`, which Cloudflare sets
 *      itself. The first other address is the visitor.
 * Without a connecting peer (Next.js middleware, fetch runtimes) the walk starts at the right end of
 * X-Forwarded-For, which the nearest proxy wrote. When no public address appears at all, the request
 * came from your own network (server-side rendering, health checks, internal services): it is marked
 * internal and never paced.
 */

export type ClientIpMode = "auto" | "socket" | { header: string } | { proxies: readonly string[] } | { hops: number };

/** Hosts whose own client header "auto" trusts once they are detected from the environment. */
export type Platform = "fly" | "vercel" | "railway" | "netlify" | "appengine" | "workers";

export const PLATFORM_HEADERS: Readonly<Record<Platform, string>> = {
  fly: "fly-client-ip",
  vercel: "x-vercel-forwarded-for",
  railway: "x-real-ip",
  netlify: "x-nf-client-connection-ip",
  appengine: "x-appengine-user-ip",
  workers: "cf-connecting-ip",
};

/** The host, from environment variables it sets for every app (null when not one of the known hosts). */
export function detectPlatform(env: Record<string, string | undefined> | undefined): Platform | null {
  if (!env) return null;
  if (env.FLY_APP_NAME) return "fly";
  if (env.VERCEL) return "vercel";
  if (env.RAILWAY_ENVIRONMENT_ID || env.RAILWAY_PROJECT_ID || env.RAILWAY_ENVIRONMENT) return "railway";
  if (env.NETLIFY) return "netlify";
  if (env.GAE_APPLICATION) return "appengine";
  return null;
}

export interface AddressRequest {
  /** The connecting peer (the socket's remote address); "" when unknown. */
  peer: string;
  /** A request header by lower-case name; several values joined with ", ". */
  header(name: string): string | undefined;
  /** An address the web framework already resolved from its own proxy settings. */
  framework?: string;
}

export interface ResolvedAddress {
  /** The visitor's address, normalized (IPv4 dotted, IPv6 compressed); "" when none could be read. */
  address: string;
  /** No public address anywhere in the chain: one of your own servers. Never paced. */
  internal: boolean;
  /** Where it came from: "framework", "platform:<host>", "cloudflare", "forwarded", "socket", "header", "hops", "proxies". */
  via: string;
}

/** Cloudflare's published ranges (cloudflare.com/ips-v4, /ips-v6; checked 2026-12-03). */
export const CLOUDFLARE_RANGES: readonly string[] = [
  "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
  "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
  "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
];

/**
 * CloudFront's origin-facing ranges (AWS's published ip-ranges.json, service CLOUDFRONT_ORIGIN_FACING;
 * checked 2026-12-04): the addresses CloudFront connects to origins from. Only CloudFront uses them.
 */
export const CLOUDFRONT_RANGES: readonly string[] = [
  "13.124.199.0/24", "130.176.0.0/18", "130.176.128.0/21", "130.176.136.0/23", "130.176.140.0/22", "130.176.144.0/20", "130.176.160.0/19", "130.176.192.0/19",
  "130.176.64.0/21", "130.176.72.0/22", "130.176.76.0/24", "130.176.78.0/23", "130.176.80.0/22", "130.176.86.0/23", "130.176.88.0/21", "130.176.96.0/19",
  "15.158.0.0/16", "18.68.0.0/16", "204.246.166.0/24", "205.251.218.0/24", "24.110.128.0/17", "3.172.0.0/18", "3.172.64.0/18", "3.29.57.0/26",
  "51.72.40.128/28", "51.72.40.144/28", "51.72.96.0/23", "51.74.20.0/24", "51.74.21.0/24", "51.74.22.0/24", "52.46.0.0/18", "52.82.128.0/23",
  "52.82.134.0/23", "54.182.128.0/20", "54.182.144.0/21", "54.182.154.0/23", "54.182.156.0/22", "54.182.160.0/21", "54.182.172.0/22", "54.182.176.0/21",
  "54.182.184.0/22", "54.182.188.0/23", "54.182.224.0/21", "54.182.240.0/21", "54.182.248.0/22", "54.239.134.0/23", "54.239.170.0/23", "54.239.204.0/22",
  "54.239.208.0/21", "64.252.128.0/18", "64.252.64.0/18", "70.132.0.0/18",
  "2001:3fc6:4::/48", "2001:3fc6:5::/48", "2406:da10:847f:a100::/56", "2406:da11:438:2300::/56", "2406:da12:4b:c200::/56", "2406:da12:8b2e:9c00::/56",
  "2406:da14:17bd:2f00::/56", "2406:da14:80bb:ea00::/56", "2406:da16:c01:c200::/56", "2406:da18:9fa:1b00::/56", "2406:da19:e19:4a00::/56", "2406:da1a:6df:6c00::/56",
  "2406:da1b:e7c:ad00::/56", "2406:da1c:787:2b00::/56", "2406:da1c:8d8c:4600::/56", "2406:da1e:705:1600::/56", "2406:da1f:396:9100::/56", "2600:1f11:e79:a800::/56",
  "2600:1f13:417:4d00::/56", "2600:1f16:1923:3000::/56", "2600:1f17:4356:f100::/56", "2600:1f18:7530:7200::/56", "2600:1f1a:4568:b500::/56", "2600:1f1c:da:600::/56",
  "2600:1f1e:a7:2300::/56", "2600:9000:1000::/36", "2600:9000:5200::/40", "2600:9000:6000::/36", "2a05:d011:531:1800::/56", "2a05:d012:581:b400::/56",
  "2a05:d014:1362:b000::/56", "2a05:d016:9ed:de00::/56", "2a05:d018:1a3a:2d00::/56", "2a05:d019:80b:e300::/56", "2a05:d01a:8a9:be00::/56", "2a05:d01c:343:c300::/56",
  "2a05:d025:e59:fb00::/56",
];

/**
 * Headers whose value is always "address:port", so the last ":port" is cut even from an IPv6 address
 * written without brackets (CloudFront-Viewer-Address: "2001:db8::1:443" is 2001:db8::1, port 443).
 */
export const PORT_SUFFIXED_HEADERS: readonly string[] = ["cloudfront-viewer-address"];

/** Addresses that are never a visitor's: unspecified, private, shared (carrier-grade NAT), loopback, link-local. */
export const NON_PUBLIC_RANGES: readonly string[] = [
  "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
  "::/128", "::1/128", "fc00::/7", "fe80::/10",
];

/** At most this many X-Forwarded-For entries are read (from the right). */
export const MAX_FORWARDED = 32;

// ---------------------------------------------------------------------------------------------
// Addresses as 16 bytes (IPv4 as ::ffff:a.b.c.d)
// ---------------------------------------------------------------------------------------------

function parseIpv4(s: string): number[] | null {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  const out: number[] = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || (p.length > 1 && p.startsWith("0"))) return null;
    const n = Number(p);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}

/** An address as 16 bytes, or null. Accepts IPv4, IPv6 (with an IPv4 tail) and IPv4-mapped IPv6. */
export function parseIp(text: string): Uint8Array | null {
  const s = text.trim();
  if (!s) return null;
  const v4 = parseIpv4(s);
  if (v4) return Uint8Array.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, ...v4]);
  if (!s.includes(":") || !/^[0-9a-fA-F:.]+$/.test(s)) return null;
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const groups = (part: string): number[] | null => {
    if (part === "") return [];
    const out: number[] = [];
    const items = part.split(":");
    for (let i = 0; i < items.length; i++) {
      const it = items[i]!;
      if (i === items.length - 1 && it.includes(".")) {
        const tail = parseIpv4(it);
        if (!tail) return null;
        out.push((tail[0]! << 8) | tail[1]!, (tail[2]! << 8) | tail[3]!);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(it)) return null;
        out.push(parseInt(it, 16));
      }
    }
    return out;
  };
  const head = groups(halves[0]!);
  const tail = halves.length === 2 ? groups(halves[1]!) : [];
  if (!head || !tail) return null;
  const total = head.length + tail.length;
  if (halves.length === 2 ? total > 7 : total !== 8) return null;
  const all = [...head, ...Array<number>(8 - total).fill(0), ...tail];
  const bytes = new Uint8Array(16);
  all.forEach((g, i) => {
    bytes[i * 2] = g >> 8;
    bytes[i * 2 + 1] = g & 0xff;
  });
  return bytes;
}

const isMapped = (b: Uint8Array) => b.slice(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff;

/** The canonical text of a parsed address: dotted IPv4 (mapped forms unmapped), RFC 5952 IPv6. */
export function formatIp(b: Uint8Array): string {
  if (isMapped(b)) return `${b[12]}.${b[13]}.${b[14]}.${b[15]}`;
  const g: number[] = [];
  for (let i = 0; i < 8; i++) g.push((b[i * 2]! << 8) | b[i * 2 + 1]!);
  // The longest run of two or more zero groups (the first, on a tie) becomes "::".
  let best = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (g[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen && j - i >= 2) {
      best = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = (xs: number[]) => xs.map((x) => x.toString(16)).join(":");
  if (best === -1) return hex(g);
  return `${hex(g.slice(0, best))}::${hex(g.slice(best + bestLen))}`;
}

/**
 * One address out of a header token: quotes, brackets, ports ("1.2.3.4:80", "[::1]:443",
 * "2001:db8::1:46532" as CloudFront sends it) and zone ids removed, then normalized. Null when the
 * token is not an address ("unknown", obfuscated identifiers, garbage).
 */
export function normalizeIp(token: string | undefined): string | null {
  if (!token) return null;
  let s = token.trim().replace(/^"(.*)"$/, "$1");
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    if (end < 0) return null;
    s = s.slice(1, end);
  } else {
    const v4port = /^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/.exec(s);
    if (v4port) s = v4port[1]!;
  }
  const zone = s.indexOf("%");
  if (zone > 0) s = s.slice(0, zone);
  let b = parseIp(s);
  if (!b && s.includes(":")) {
    const cut = /^(.*):\d{1,5}$/.exec(s);
    if (cut) b = parseIp(cut[1]!);
  }
  return b ? formatIp(b) : null;
}

interface Cidr {
  bytes: Uint8Array;
  bits: number;
}

/** "a.b.c.d/n", "v6/n" or a bare address; null when malformed. */
export function parseCidr(text: string): Cidr | null {
  const [addr, len, extra] = text.trim().split("/");
  if (extra !== undefined || !addr) return null;
  const bytes = parseIp(addr);
  if (!bytes) return null;
  const v4 = parseIpv4(addr.trim()) !== null;
  const max = v4 ? 32 : 128;
  if (len !== undefined && !/^\d{1,3}$/.test(len)) return null;
  const n = len === undefined ? max : Number(len);
  if (n > max) return null;
  return { bytes, bits: v4 ? n + 96 : n };
}

function inCidr(c: Cidr, b: Uint8Array): boolean {
  let bits = c.bits;
  for (let i = 0; i < 16 && bits > 0; i++, bits -= 8) {
    const mask = bits >= 8 ? 0xff : (0xff << (8 - bits)) & 0xff;
    if ((c.bytes[i]! & mask) !== (b[i]! & mask)) return false;
  }
  return true;
}

const compile = (list: readonly string[]) => list.map(parseCidr).filter((c): c is Cidr => c !== null);
// Compiled on first use, not at import: the browser script shares this package and never resolves
// addresses, so its bundle drops these tables entirely.
let compiled: { nonPublic: readonly Cidr[]; cloudflare: readonly Cidr[]; cloudfront: readonly Cidr[] } | undefined;
const tables = () => (compiled ??= { nonPublic: compile(NON_PUBLIC_RANGES), cloudflare: compile(CLOUDFLARE_RANGES), cloudfront: compile(CLOUDFRONT_RANGES) });

/**
 * What pace, claims and visitor hashes key an address by: an IPv6 address by its /64 (one host or
 * home network's whole block, which its owner can rotate through freely), an IPv4 one as it is.
 * "" for anything that isn't an address.
 */
export function addressKey(address: string | undefined): string {
  const ip = normalizeIp(address);
  if (!ip) return "";
  if (!ip.includes(":")) return ip;
  const b = parseIp(ip)!;
  const prefix = new Uint8Array(16);
  prefix.set(b.subarray(0, 8));
  return `${formatIp(prefix)}/64`;
}

/** Whether an address (any text form) belongs to one of the ranges. */
export function ipInRanges(address: string, ranges: readonly string[] | readonly Cidr[]): boolean {
  const b = parseIp(address);
  if (!b) return false;
  const cidrs = (typeof ranges[0] === "string" ? compile(ranges as readonly string[]) : (ranges as readonly Cidr[])) as readonly Cidr[];
  return cidrs.some((c) => inCidr(c, b));
}

/** A visitor's address could be this one: not private, shared, loopback, link-local or unspecified. */
export function isPublicIp(address: string): boolean {
  const b = parseIp(address);
  return !!b && !tables().nonPublic.some((c) => inCidr(c, b));
}

// ---------------------------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------------------------

/** The addresses in X-Forwarded-For, normalized, junk dropped; at most the last MAX_FORWARDED entries. */
function forwardedOf(req: AddressRequest): string[] {
  return (req.header("x-forwarded-for") ?? "")
    .split(",")
    .map((t) => t.trim())
    .filter(Boolean)
    .slice(-MAX_FORWARDED)
    .map((t) => normalizeIp(t))
    .filter((x): x is string => !!x);
}

const result = (address: string, via: string): ResolvedAddress => ({ address, internal: !isPublicIp(address), via });

/**
 * Right to left through [...X-Forwarded-For, peer], skipping your own hops (and, under "auto",
 * CloudFront's); a Cloudflare hop answers with cf-connecting-ip. The first other address is the visitor.
 */
function walk(req: AddressRequest, trusted: readonly Cidr[], via: string, cdns: boolean): ResolvedAddress {
  const peer = normalizeIp(req.peer);
  const chain = [...forwardedOf(req), ...(peer ? [peer] : [])];
  let edge = "";
  for (let i = chain.length - 1; i >= 0; i--) {
    const ip = chain[i]!;
    const b = parseIp(ip)!;
    const { nonPublic, cloudflare, cloudfront } = tables();
    if (nonPublic.some((c) => inCidr(c, b)) || trusted.some((c) => inCidr(c, b))) continue;
    if (cdns && cloudfront.some((c) => inCidr(c, b))) {
      edge = ip;
      continue;
    }
    if (cdns && cloudflare.some((c) => inCidr(c, b))) {
      const client = normalizeIp(req.header("cf-connecting-ip"));
      return client ? result(client, "cloudflare") : { address: ip, internal: false, via };
    }
    return { address: ip, internal: false, via: peer && i === chain.length - 1 ? "socket" : via };
  }
  // Only a CDN's address: public, so not one of yours.
  if (edge) return { address: edge, internal: false, via };
  // Nothing public: one of your own machines. Keyed by the nearest address (normally the peer).
  return { address: chain[chain.length - 1] ?? "", internal: true, via: "socket" };
}

/** The address in a client-address header (the first, if it holds a list); ports cut as the header writes them. */
function headerAddress(req: AddressRequest, name: string): string | null {
  const first = req.header(name)?.split(",")[0]?.trim();
  if (!first) return null;
  if (PORT_SUFFIXED_HEADERS.includes(name) && !first.startsWith("[")) return normalizeIp(first.replace(/:\d{1,5}$/, ""));
  return normalizeIp(first);
}

/**
 * The visitor's address under `mode` (default "auto"). `platform` is the host detected from the
 * environment (detectPlatform), passed in so the result never depends on hidden state.
 */
export function resolveClientAddress(req: AddressRequest, mode: ClientIpMode = "auto", platform: Platform | null = null): ResolvedAddress {
  const peer = normalizeIp(req.peer) ?? "";
  if (mode === "socket") return result(peer, "socket");
  if (typeof mode === "object" && "header" in mode) {
    const ip = headerAddress(req, mode.header.toLowerCase());
    return ip ? result(ip, "header") : result(peer, "socket");
  }
  if (typeof mode === "object" && "hops" in mode) {
    // Each of your `hops` proxies appends one entry, so the visitor is the hops-th from the right,
    // counted in X-Forwarded-For alone: the same with or without a connecting peer.
    // Fewer entries than proxies: the request came around some of them, so no entry is known to be a
    // proxy's. It's read as the default chain is (your own hops skipped, the connecting address when
    // it's public), never by taking an entry the client may have written.
    const xff = forwardedOf(req);
    if (xff.length < mode.hops) return walk(req, [], "hops", false);
    return result(xff[xff.length - mode.hops]!, "hops");
  }
  if (typeof mode === "object" && "proxies" in mode) return walk(req, compile(mode.proxies), "proxies", false);

  // auto
  const framework = normalizeIp(req.framework);
  if (framework) return result(framework, "framework");
  if (platform) {
    const ip = headerAddress(req, PLATFORM_HEADERS[platform]);
    if (ip) return result(ip, `platform:${platform}`);
  }
  return walk(req, [], "forwarded", true);
}

/** Whether `value` is a valid clientIp mode (for config validation). Functions are checked by the caller. */
export function clientIpModeProblem(value: unknown): string | null {
  if (value === "auto" || value === "socket") return null;
  if (!value || typeof value !== "object" || Array.isArray(value)) return 'must be "auto", "socket", { header }, { proxies } or { hops }';
  const keys = Object.keys(value);
  if (keys.length !== 1) return "must set exactly one of header, proxies or hops";
  const v = value as Record<string, unknown>;
  if ("header" in v) return typeof v.header === "string" && /^[A-Za-z0-9-]+$/.test(v.header) ? null : "header must be a header name";
  if ("hops" in v) return Number.isInteger(v.hops) && (v.hops as number) >= 1 && (v.hops as number) <= MAX_FORWARDED ? null : `hops must be a whole number from 1 to ${MAX_FORWARDED}`;
  if ("proxies" in v) {
    if (!Array.isArray(v.proxies) || !v.proxies.length) return "proxies must be a non-empty list of addresses or ranges";
    const bad = v.proxies.find((p) => typeof p !== "string" || !parseCidr(p));
    return bad === undefined ? null : `proxies has an entry that is not an address or range: ${JSON.stringify(bad)}`;
  }
  return "must set exactly one of header, proxies or hops";
}
