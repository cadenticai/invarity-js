// Where the SDK talks to Reguard. Pure functions (no DOM), so they are testable anywhere.
//
// Same-origin (the default "/_s", served by the site's server, CDN or framework rewrite) keeps every
// probe. A script loaded straight from Reguard (https://api.reguard.site/_s/sdk.js) talks to Reguard
// cross-origin instead: everything works except the source-map canary's same-origin fingerprint.

/**
 * The prefix for a script-tag install: an explicit `data-prefix` wins; otherwise the folder the
 * script was loaded from when it is Reguard's own path (`…/sdk.js` or a pinned `…/sdk/<version>.js`),
 * written as a path when same-origin and as a full URL when not; otherwise "/_s".
 */
export function prefixFromScript(scriptSrc: string | null | undefined, pageHref: string, explicit?: string | null): string {
  let page: URL;
  try {
    page = new URL(pageHref);
  } catch {
    return explicit || "/_s";
  }
  const relative = (u: URL, path: string) => (u.origin === page.origin ? path : `${u.origin}${path}`);
  if (explicit) {
    try {
      const u = new URL(explicit, page);
      return relative(u, u.pathname.replace(/\/+$/, ""));
    } catch {
      return "/_s";
    }
  }
  if (scriptSrc) {
    try {
      const u = new URL(scriptSrc, page);
      const m = /^(.*)\/sdk(?:\.js|\/[^/]+\.js)$/.exec(u.pathname);
      if (m) return relative(u, m[1] ?? "");
    } catch {
      /* fall through to the default */
    }
  }
  return "/_s";
}

/** Whether requests to `prefix` leave the page's origin (then they go without credentials, as simple requests). */
export function isCrossOrigin(prefix: string, pageOrigin: string): boolean {
  try {
    return new URL(prefix, pageOrigin).origin !== new URL(pageOrigin).origin;
  } catch {
    return false;
  }
}
