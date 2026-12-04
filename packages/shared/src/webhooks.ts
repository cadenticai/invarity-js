/**
 * Webhook signatures (collector 0.9). Every delivery carries
 *
 *   Reguard-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<raw body>")>
 *
 * with one v1 per signing secret in use (two for a day after the secret is rotated). WebCrypto only,
 * so the same code signs in the collector and verifies in Node, Workers, Deno and Bun.
 */

export const WEBHOOK_SIGNATURE_HEADER = "reguard-signature";
/** How far a delivery's timestamp may be from now, in seconds (replayed deliveries are refused). */
export const WEBHOOK_TOLERANCE_SECONDS = 300;

export type WebhookErrorCode = "missing_secret" | "missing_signature" | "malformed_signature" | "expired" | "bad_signature" | "bad_payload";

export class WebhookSignatureError extends Error {
  constructor(
    readonly code: WebhookErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "ReguardWebhookError";
  }
}

const enc = new TextEncoder();
type HmacKey = Awaited<ReturnType<typeof crypto.subtle.importKey>>;

function hmacKey(secret: string): Promise<HmacKey> {
  return crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

function signedBytes(timestamp: number, payload: string | Uint8Array): Uint8Array<ArrayBuffer> {
  const head = enc.encode(`${timestamp}.`);
  const body = typeof payload === "string" ? enc.encode(payload) : payload;
  const out = new Uint8Array(new ArrayBuffer(head.length + body.length));
  out.set(head, 0);
  out.set(body, head.length);
  return out;
}

function hex(bytes: ArrayBuffer): string {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function unhex(s: string): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(s.length / 2));
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** The header value for `payload` (the exact bytes sent), signed with each secret given. */
export async function signWebhookPayload(secrets: string | readonly string[], payload: string | Uint8Array, timestamp: number): Promise<string> {
  const t = Math.floor(timestamp);
  const data = signedBytes(t, payload);
  const sigs: string[] = [];
  for (const secret of typeof secrets === "string" ? [secrets] : secrets) {
    sigs.push(`v1=${hex(await crypto.subtle.sign("HMAC", await hmacKey(secret), data))}`);
  }
  return [`t=${t}`, ...sigs].join(",");
}

/** `t` and every v1 signature of a header; null when it isn't one. */
export function parseWebhookSignature(header: string): { t: number; v1: string[] } | null {
  let t: number | undefined;
  const v1: string[] = [];
  for (const part of header.split(",")) {
    const i = part.indexOf("=");
    if (i < 1) continue;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    if (k === "t" && /^\d{1,12}$/.test(v)) t = Number(v);
    else if (k === "v1" && /^[0-9a-f]{64}$/.test(v)) v1.push(v);
  }
  return t === undefined || !v1.length ? null : { t, v1 };
}

/**
 * Throws a WebhookSignatureError unless `header` signs `payload` with `secret` within `tolerance`
 * seconds of `now` (epoch seconds). Pass the raw body exactly as received: parsed and re-serialized
 * JSON no longer matches.
 */
export async function verifyWebhookSignature(
  payload: string | Uint8Array,
  header: string | null | undefined,
  secret: string | null | undefined,
  options: { tolerance?: number; now?: number } = {},
): Promise<void> {
  if (!secret) throw new WebhookSignatureError("missing_secret", "No webhook signing secret: pass it, or set REGUARD_WEBHOOK_SECRET.");
  if (!header) throw new WebhookSignatureError("missing_signature", "No Reguard-Signature header on this request.");
  const parsed = parseWebhookSignature(header);
  if (!parsed) throw new WebhookSignatureError("malformed_signature", "The Reguard-Signature header isn't in the form t=…,v1=….");
  const tolerance = options.tolerance ?? WEBHOOK_TOLERANCE_SECONDS;
  const now = options.now ?? Math.floor(Date.now() / 1000);
  if (tolerance > 0 && Math.abs(now - parsed.t) > tolerance) {
    throw new WebhookSignatureError("expired", `The delivery is signed ${Math.abs(now - parsed.t)} s from now, more than the ${tolerance} s allowed (a replay, or a clock that's off).`);
  }
  const key = await hmacKey(secret);
  const data = signedBytes(parsed.t, payload);
  for (const sig of parsed.v1) {
    if (await crypto.subtle.verify("HMAC", key, unhex(sig), data)) return;
  }
  throw new WebhookSignatureError("bad_signature", "The signature doesn't match: check the signing secret, and pass the raw request body.");
}
