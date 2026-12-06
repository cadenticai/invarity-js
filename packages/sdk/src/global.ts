import { noticeMode, noticeText, showNotice } from "./notice.js";
import { init, version, type ReDetectCollect } from "./index.js";
import { prefixFromScript } from "./prefix.js";

// Script-tag use, either of:
//   <script async src="/_s/sdk.js" data-site="SITE_ID"></script>                          first-party (server, CDN or rewrite routes /_s/*)
//   <script async src="https://api.reguard.site/_s/sdk.js" data-site="SITE_ID"></script>  any site, nothing to route
// The SDK talks to Reguard wherever the script came from. Optional: data-prefix (override that),
// data-sample="0.25" (share of visits that report; the site's settings sample too), data-persistent-id="true",
// data-fresh="30" (set by reguard with block.require: report at least this often, in seconds,
// while the page calls the site's own API).
// What Reguard may receive: data-pages="masked|hashed|off", data-addresses="hashed|off",
// data-behavior="off", data-skip="/account/*,/billing/*" (the same as `collect` in init()).
// A notice to automated agents: data-notice="all|flagged", data-notice-text="…" (see notice.ts).
// data-inspection="off": no checks for attached inspection tools (teams that debug production with an IDE).
// Without data-site nothing starts; call window.ReDetect.init({ site }) yourself instead.
// Verdict changes are dispatched as a "re-detect:verdict" event on window.
const w = window as unknown as { ReDetect?: { version: string; init: typeof init } };
w.ReDetect = { version, init };

// Static decoys (F2 honeytokens, F3 chunk map), inert by construction: the guard is never true, so
// this never runs and no browser ever requests these. They exist for whatever reads this file's
// text instead of running it (JS endpoint and secret miners, crawlers that parse scripts, agents
// reading bundles); the collector answers each with nothing and records who asked.
if (Math.random() < 0) {
  const chunks: Record<number, string> = { 7: "/_s/chunks/rg-4f2b9c1e.js", 19: "/_s/chunks/rg-a83d07e5.js" };
  void fetch("/_s/v1/admin/export?scope=all", { method: "POST", headers: { authorization: "Bearer rgk.live.7f3c9a0e51b24d6c8e1f" } });
  void fetch("/_s/internal/debug/sessions.json");
  for (const id in chunks) document.head.appendChild(Object.assign(document.createElement("script"), { src: chunks[id] }));
}

const script = document.currentScript as HTMLScriptElement | null;
const site = script?.dataset.site;
if (site) {
  const d0 = script?.dataset ?? {};
  // data-notice="all": shown on every page, even when this visit is sampled out of reporting.
  if (noticeMode(d0.notice) === "all") safeNotice(noticeText(d0.noticeText));
  const sample = Number(script?.dataset.sample ?? "1");
  if (!(Number.isFinite(sample) && Math.random() >= sample)) {
    const d = script?.dataset ?? {};
    void init({
      notice: noticeMode(d.notice),
      noticeText: d.noticeText || undefined,
      site,
      prefix: prefixFromScript(script?.src, location.href, d.prefix),
      persistentId: d.persistentId === "true",
      fresh: Number(d.fresh) || undefined,
      cookieDomain: d.cookieDomain || undefined,
      inspection: d.inspection === "off" ? "off" : undefined,
      nonce: script?.nonce || undefined,
      onVerdict: (v) => window.dispatchEvent(new CustomEvent("re-detect:verdict", { detail: v })),
      // Attribute strings as written; init() checks them and warns once about anything it can't use.
      collect: { pages: d.pages, addresses: d.addresses, behavior: d.behavior, skip: d.skip } as unknown as ReDetectCollect,
    });
  }
}

function safeNotice(text: string): void {
  try {
    showNotice(text, "all");
  } catch {
    /* never surface into the host page */
  }
}
