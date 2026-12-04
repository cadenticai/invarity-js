/**
 * reguard/testing: helpers for your own tests. Make a visitor Reguard has flagged (or a clean one)
 * without running a browser, and check how your app responds.
 *
 *   import { testKey, verdictCookie, claim } from "reguard/testing";
 *   const key = testKey("shop");                      // pass it as reguard({ key }) or REGUARD_KEY
 *   const cookie = await verdictCookie(key, { claims: [claim("unauthorized_extraction", "alert")] });
 *   await request(app).get("/api/items").set("cookie", cookie).expect(429);
 *
 * Never use a test key in production: it only signs verdicts your tests make up.
 */
import { formatSiteKey, type Label, parseSiteKey, signVerdict, signWebhookPayload, type Stage, type VerdictClaim } from "@re-detect/shared";
import { VERDICT_TTL_MS } from "./core.js";

/** A fresh, valid key for a made-up site (random secret each call). */
export function testKey(site = "test-site"): string {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  const secret = btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return formatSiteKey(site, 1, secret);
}

/** One claim, as Reguard would make it (default stage "alert", rule "test.claim.<label>"). */
export function claim(label: Label, stage: Stage = "alert", rule = `test.claim.${label}`): VerdictClaim {
  return { rule, label, stage };
}

/**
 * A Cookie header value (`_s=…; _sv=…`) carrying a verdict signed with `key`: no claims for a clean
 * visitor, claims for a flagged one. Valid for 10 minutes from `issuedAt` (default now).
 */
export async function verdictCookie(key: string, options: { claims?: VerdictClaim[]; sid?: string; issuedAt?: number; visitor?: string } = {}): Promise<string> {
  const parsed = parseSiteKey(key);
  if (!parsed?.site) throw new TypeError("[reguard] verdictCookie needs an rgk.… key (testKey() makes one)");
  const claims = options.claims ?? [];
  const sid = options.sid ?? "test_session_0123456789";
  const token = await signVerdict(parsed.secret, {
    v: 1,
    sid,
    site: parsed.site,
    outcome: claims.length ? "review" : "insufficient_evidence",
    claims,
    exp: (options.issuedAt ?? Date.now()) + VERDICT_TTL_MS,
    ...(options.visitor ? { vid: options.visitor } : {}),
  });
  return `_s=${sid}; _sv=${token}`;
}

/**
 * A Reguard-Signature header for `payload` (the exact body you'll send to your webhook handler),
 * signed with `secret` at `timestamp` (epoch seconds, default now): test your handler without Reguard.
 *
 *   const body = JSON.stringify({ id: "evt_1", type: "visitor.caught", created: 0, site: "shop", data: {} });
 *   await request(app).post("/hooks/reguard").set("reguard-signature", await signWebhook("whsec_test", body)).send(body);
 */
export function signWebhook(secret: string, payload: string | Uint8Array, options: { timestamp?: number } = {}): Promise<string> {
  return signWebhookPayload(secret, payload, options.timestamp ?? Math.floor(Date.now() / 1000));
}
