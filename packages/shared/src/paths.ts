/**
 * Request paths for matching rules (`require`, `allow`, `collect.skip`, `ignore`, source-map denial).
 * Runtime-neutral; the Python and Go SDKs implement the same rules (sdks/conformance/vectors.json).
 *
 * Frameworks route on different forms of the same path: Express on the raw path, Flask, Django,
 * Starlette and Go's ServeMux on the decoded one, static file servers on a decoded and normalized
 * one. A rule checked against only one form can be walked around with the other (`/%61pi/items`
 * reaches `/api/items`; `/app.js%2Emap` is served as `/app.js.map`). So every rule sees both:
 * - `raw`: the path as sent, without query or fragment (absolute-form targets cut to their path);
 * - `decoded`: percent-decoded once, `\` read as `/` (as URL parsers read it), `//` collapsed and
 *   `.`/`..` segments resolved.
 * Protections apply when either form matches; exemptions only when both do. Summaries keep the raw
 * path.
 */

export interface CanonicalPath {
  raw: string;
  decoded: string;
}

/**
 * Percent-decoding, once. When the path holds a malformed escape or the bytes aren't UTF-8, only
 * escapes of ASCII characters (%00-%7F) are decoded and the rest stay as they are.
 */
export function decodeOnce(s: string): string {
  if (!s.includes("%")) return s;
  try {
    return decodeURIComponent(s);
  } catch {
    return s.replace(/%([0-7][0-9a-fA-F])/g, (_, h: string) => String.fromCharCode(parseInt(h, 16)));
  }
}

/** `//` collapsed, then `.` and `..` resolved (RFC 3986 section 5.2.4); never climbs above `/`. */
export function normalizeSegments(path: string): string {
  const collapsed = path.replace(/\/{2,}/g, "/");
  const segs = collapsed.split("/");
  const out: string[] = [];
  for (let i = 1; i < segs.length; i++) {
    const s = segs[i]!;
    const last = i === segs.length - 1;
    if (s === ".") {
      if (last) out.push("");
    } else if (s === "..") {
      out.pop();
      if (last) out.push("");
    } else out.push(s);
  }
  return `/${out.join("/")}`;
}

/** Both forms of a request target (`req.url`, a RequestURI, a WSGI path): see the module comment. */
export function canonicalPath(target: string | undefined): CanonicalPath {
  let t = target || "/";
  const abs = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/?#]*/.exec(t);
  if (abs) t = t.slice(abs[0].length) || "/";
  const cut = t.search(/[?#]/);
  let raw = cut === -1 ? t : t.slice(0, cut);
  if (!raw.startsWith("/")) raw = `/${raw}`;
  return { raw, decoded: normalizeSegments(decodeOnce(raw).replace(/\\/g, "/")) };
}

/**
 * A protection (require, source maps, skip, ignore) applies when either form matches; build its
 * matcher with protectionMatcher, which ignores case (routers like Express's match /API as /api).
 */
export function matchesEither(matcher: (path: string) => boolean, p: CanonicalPath): boolean {
  return matcher(p.raw) || matcher(p.decoded);
}

/** An exemption (block.allow) applies only when both forms match. */
export function matchesBoth(matcher: (path: string) => boolean, p: CanonicalPath): boolean {
  return matcher(p.raw) && matcher(p.decoded);
}

/** A source map request (`*.map`), in either form. */
export function isSourceMapPath(p: CanonicalPath): boolean {
  return /\.map$/i.test(p.raw) || /\.map$/i.test(p.decoded);
}
