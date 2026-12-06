// Public types of @re-detect/sdk. Kept by hand (the implementation is in src/); src/types-check.ts
// fails the typecheck if the two drift apart.

export type Label = "rea" | "automated_exploration" | "unauthorized_extraction";
export type Outcome = "insufficient_evidence" | "review" | "restrict";
export type Stage = "candidate" | "alert" | "enforce";

export interface VerdictClaim {
  rule: string;
  label: Label;
  /** candidate = shadow (not yet validated); alert = validated for review; enforce = validated for restriction. */
  stage: Stage;
}

export interface Verdict {
  sid: string;
  outcome: Outcome;
  claims?: VerdictClaim[];
  /** Signed form of this verdict; also stored in the `_sv` cookie for the site's server. */
  token?: string;
}

export interface ReDetectOptions {
  /** The site's public id. */
  site: string;
  /** Where Reguard answers: a first-party path on this origin (default "/_s") or its full URL ("https://api.reguard.site/_s"). */
  prefix?: string;
  /** Called when the verdict for this visit changes. Enforce on the server, not here. */
  onVerdict?: (verdict: Verdict) => void;
  /** Keep a random device id in localStorage across visits (default false). */
  persistentId?: boolean;
  /** What Reguard may receive from this page. Every setting has a default. */
  collect?: ReDetectCollect;
  /** Seconds a verdict may age while the page calls the site's own API (set by reguard with `block.require`). */
  fresh?: number;
  /** A parent domain for Reguard's cookies (e.g. "example.com"), so sibling hosts (api.example.com) see the verdict. */
  cookieDomain?: string;
  /** "off": skip the checks for attached inspection tools (teams that attach an IDE debugger to production pages). Default on. */
  inspection?: "on" | "off";
  /** The CSP nonce of Reguard's script tag, passed on to the small scripts it loads. */
  nonce?: string;
}

export interface ReDetectCollect {
  /** The page's address: "masked" (ids, emails, long tokens replaced before sending; default), "hashed" or "off" (not sent). */
  pages?: "masked" | "hashed" | "off";
  /** "off": Reguard keeps no address for this visit, not even a hash. Default "hashed". */
  addresses?: "hashed" | "off";
  /** false: no click, key, scroll or pointer timings. Default true. */
  behavior?: boolean;
  /** Pages the SDK never runs on: `*` matches anything; "/account/*" also covers "/account". */
  skip?: string[];
}

export declare const version: string;

/** Start observing this page. Idempotent; never throws into the host page. */
export declare function init(options: ReDetectOptions): Promise<void>;
