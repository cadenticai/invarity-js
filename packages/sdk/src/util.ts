/** Helpers that must not depend on page-patched globals. */

/** Cross-module callbacks: the transport listens, the probes call. */
export const hooks: {
  /** The page's own code made an API call to the site (same origin, or a sibling host under cookieDomain). */
  apiCall?: () => void;
  /** The validated parent domain Reguard's cookies are set for (cookieDomain), if any. */
  cookieDomain?: string;
} = {};

let pristineToString: (this: unknown) => string = Function.prototype.toString;
let pristineGlobalKeys: Set<string> | undefined;

/**
 * Take Function.prototype.toString and a reference global from a fresh same-origin realm so
 * that patches made in the page's main world (stealth plugins, automation init scripts)
 * cannot hide themselves from our native-code checks.
 */
export function initPristineRealm(): void {
  try {
    const frame = document.createElement("iframe");
    frame.style.display = "none";
    frame.setAttribute("aria-hidden", "true");
    frame.tabIndex = -1;
    (document.body ?? document.documentElement).appendChild(frame);
    const w = frame.contentWindow as (Window & typeof globalThis) | null;
    if (w) {
      pristineToString = w.Function.prototype.toString;
      pristineGlobalKeys = new Set(Object.getOwnPropertyNames(w));
    }
    // Detach immediately: the realm's functions stay usable, and the page's frame list is left
    // untouched (tools that walk every frame, e.g. REA's connect-mode policy check, would otherwise
    // trip over an about:blank frame).
    frame.remove();
  } catch {
    /* sandboxed or CSP-restricted: fall back to this realm */
  }
}

export function fnSource(fn: unknown): string {
  try {
    return pristineToString.call(fn);
  } catch {
    return "";
  }
}

const NATIVE_RE = /\{\s*\[native code\]\s*\}\s*$/;

export function isNative(fn: unknown): boolean {
  return typeof fn === "function" && NATIVE_RE.test(fnSource(fn));
}

export function referenceGlobalKeys(): Set<string> | undefined {
  return pristineGlobalKeys;
}

export function safe(fn: () => void): void {
  try {
    fn();
  } catch {
    /* probes are best-effort; one failure must not affect the page or other probes */
  }
}

export function randomId(bytes = 12): string {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return Array.from(a, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function every(ms: number, fn: () => void): void {
  const tick = () => {
    safe(fn);
    setTimeout(tick, ms);
  };
  setTimeout(tick, ms);
}

/** Run work when the main thread is idle (falls back to a timeout). */
export function idle(fn: () => void, timeout = 2000): void {
  const ric = (globalThis as { requestIdleCallback?: (cb: () => void, o?: { timeout: number }) => void })
    .requestIdleCallback;
  if (ric) ric(() => safe(fn), { timeout });
  else setTimeout(() => safe(fn), 1);
}
