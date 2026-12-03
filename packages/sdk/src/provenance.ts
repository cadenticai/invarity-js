/**
 * Provenance: did the page's own code start this call? The outermost frame of a call stack says
 * where the chain began. Code the page loaded runs from a URL (its scripts, inline scripts at the
 * document's address, blobs it made). Code someone evaluated into the page has none: CDP
 * Runtime.evaluate / callFunctionOn (every automation framework and agent, known or not), the
 * DevTools console, bookmarklets. Extensions run from their own scheme and are kept apart.
 */
export type CallOrigin = "page" | "injected" | "extension";

const AT = /^\s*at (.*)$/;
const POSITION = /:\d+:\d+$/;
const PAGE_SCHEME = /^(?:https?|blob|file|data):/i;
const EXTENSION_SCHEME = /^(?:chrome|moz|safari-web)-extension:/i;

/** Where a frame's code came from: its location without line and column, or null for native frames. */
export function frameLocation(line: string): string | null {
  const m = AT.exec(line);
  if (!m) return null;
  const rest = m[1]!.trim();
  // eval / new Function: owned by whatever called eval, deepest first ("eval at f (eval at g (URL…")).
  if (/\beval at\b/.test(rest)) {
    const url = /\((?:https?|blob|file):[^\s()]+?:\d+:\d+\)/i.exec(rest);
    if (url) return url[0].slice(1, -1).replace(POSITION, "");
    const ext = /\((?:chrome|moz|safari-web)-extension:[^\s()]+?:\d+:\d+\)/i.exec(rest);
    return ext ? ext[0].slice(1, -1).replace(POSITION, "") : "<anonymous>";
  }
  const loc = rest.endsWith(")") ? rest.slice(rest.lastIndexOf("(") + 1, -1) : rest;
  // Native frames ("at new Promise (<anonymous>)", "at Array.forEach (<anonymous>)", "index 0") have
  // no position: they never start a chain of their own.
  if (!POSITION.test(loc)) return null;
  return loc.replace(POSITION, "");
}

/** The origin of the call chain in a V8 stack string; "page" when it can't be told (precision first). */
export function callOrigin(stack: string): CallOrigin {
  const lines = stack.split("\n");
  for (let i = lines.length - 1; i >= 0; i--) {
    const loc = frameLocation(lines[i]!);
    if (loc === null) continue;
    if (PAGE_SCHEME.test(loc)) return "page";
    if (EXTENSION_SCHEME.test(loc)) return "extension";
    return "injected";
  }
  return "page";
}

/** Same-origin request target (the site's own API), from fetch's or XHR.open's first argument. */
export function sameOriginTarget(input: unknown, base: string): boolean {
  try {
    const raw =
      typeof input === "string" ? input : input instanceof URL ? input.href : typeof (input as { url?: unknown })?.url === "string" ? (input as { url: string }).url : "";
    if (!raw) return false;
    const u = new URL(raw, base);
    return u.origin === new URL(base).origin;
  } catch {
    return false;
  }
}

/** Whether a fetch/XHR target is on `domain` or one of its subdomains (https or http). */
export function siblingTarget(input: unknown, domain: string): boolean {
  try {
    const raw =
      typeof input === "string" ? input : input instanceof URL ? input.href : typeof (input as { url?: unknown })?.url === "string" ? (input as { url: string }).url : "";
    if (!raw) return false;
    const host = new URL(raw, location.href).hostname.toLowerCase();
    return host === domain || host.endsWith(`.${domain}`);
  } catch {
    return false;
  }
}
