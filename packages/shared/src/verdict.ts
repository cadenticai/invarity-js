/**
 * Signed verdicts: the collector signs what it concluded about a session with the site's key, the
 * SDK stores the token in the first-party `_sv` cookie, and the site's own server verifies it
 * (packages/node) before deciding what to serve. WebCrypto only, so it runs in browsers, Node 20+
 * and edge runtimes alike. A token is useless on another site or for another session.
 */
import type { Label, Outcome } from "./index.js";

export type Stage = "candidate" | "alert" | "enforce";

export interface VerdictClaim {
  rule: string;
  label: Label;
  /** candidate = shadow (not yet validated), alert = validated for review, enforce = validated for restriction. */
  stage: Stage;
}

export interface VerdictPayload {
  v: 1;
  sid: string;
  site: string;
  outcome: Outcome;
  claims: VerdictClaim[];
  /** Expiry, epoch ms. */
  exp: number;
  /**
   * The visitor (collector 0.9+): Reguard's id for everything one browser does, stable across its page
   * loads. Signed with the rest, so it can't be forged; use it to look the visitor up (GET
   * /v1/visitors/:id) or to match webhook events.
   */
  vid?: string;
}

export const VERDICT_COOKIE = "_sv";
export const SESSION_COOKIE = "_s";

const enc = new TextEncoder();
// Named via importKey so it types the same under DOM and Node-only libs.
type HmacKey = Awaited<ReturnType<typeof crypto.subtle.importKey>>;
const keys = new Map<string, Promise<HmacKey>>();

function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function unb64url(s: string): Uint8Array<ArrayBuffer> {
  const pad = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  const bin = atob(pad);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function hmacKey(siteKey: string): Promise<HmacKey> {
  let k = keys.get(siteKey);
  if (!k) {
    k = crypto.subtle.importKey("raw", enc.encode(siteKey), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
    keys.set(siteKey, k);
  }
  return k;
}

export async function signVerdict(siteKey: string, payload: VerdictPayload): Promise<string> {
  const body = b64url(enc.encode(JSON.stringify(payload)));
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", await hmacKey(siteKey), enc.encode(`v1.${body}`)));
  return `v1.${body}.${b64url(sig)}`;
}

/**
 * The payload if the token is authentic, unexpired and (when given) for this site and session;
 * otherwise null. Never throws.
 */
export async function verifyVerdict(
  siteKey: string,
  token: string | undefined,
  expect: { site?: string; sid?: string; now?: number } = {},
): Promise<VerdictPayload | null> {
  try {
    if (!token) return null;
    const [v, body, sig] = token.split(".");
    if (v !== "v1" || !body || !sig) return null;
    const ok = await crypto.subtle.verify("HMAC", await hmacKey(siteKey), unb64url(sig), enc.encode(`v1.${body}`));
    if (!ok) return null;
    const p = JSON.parse(new TextDecoder().decode(unb64url(body))) as VerdictPayload;
    if (p.v !== 1 || p.exp < (expect.now ?? Date.now())) return null;
    if (expect.site !== undefined && p.site !== expect.site) return null;
    if (expect.sid !== undefined && p.sid !== expect.sid) return null;
    return p;
  } catch {
    return null;
  }
}

/** Read one cookie from a Cookie header. */
export function cookieValue(header: string | null | undefined, name: string): string | undefined {
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return undefined;
}
