/**
 * A hash of this device's traits (SDK 0.9): screen, pixel ratio, time zone, languages, cores, memory,
 * platform and touch points. Only the hash leaves the page. The collector keeps it only for visitors
 * it catches, to recognize their next session if they clear their cookies, and only together with
 * the visitor's (keyed) address and browser.
 */
export function deviceKey(): string | undefined {
  try {
    const n = navigator as Navigator & { deviceMemory?: number };
    const parts = [
      screen.width,
      screen.height,
      screen.colorDepth,
      Math.round((globalThis.devicePixelRatio || 1) * 100),
      Intl.DateTimeFormat().resolvedOptions().timeZone,
      (n.languages?.length ? n.languages : [n.language]).join(","),
      n.hardwareConcurrency,
      n.deviceMemory,
      n.platform,
      n.maxTouchPoints,
    ];
    return cyrb53(parts.join("|")).toString(36).padStart(11, "0");
  } catch {
    return undefined;
  }
}

/** A fast 53-bit string hash (cyrb53, public domain). */
function cyrb53(str: string, seed = 0): number {
  let h1 = 0xdeadbeef ^ seed;
  let h2 = 0x41c6ce57 ^ seed;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return 4294967296 * (2097151 & h2) + (h1 >>> 0);
}
