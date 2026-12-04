/**
 * Family C — browser-stack tells (headless builds, open-source Chromium, launch switches) and
 * Family D — emulation overrides (Emulation.setLocaleOverride / setTimezoneOverride /
 * setDeviceMetricsOverride / setEmulatedMedia / setFocusEmulationEnabled), including
 * mid-session changes made when a tool attaches to a live tab.
 */
import type { Recorder } from "../recorder.js";
import { every, safe } from "../util.js";

export function collectStackTells(rec: Recorder): void {
  const nav = navigator as Navigator & {
    userAgentData?: {
      brands?: Array<{ brand: string; version: string }>;
      mobile?: boolean;
      platform?: string;
      getHighEntropyValues?: (hints: string[]) => Promise<Record<string, unknown>>;
    };
    deviceMemory?: number;
    connection?: { rtt?: number; effectiveType?: string; downlink?: number };
  };
  safe(() => {
    rec.set("c.ua", nav.userAgent);
    rec.set("c.ua_headless", /HeadlessChrome/.test(nav.userAgent));
    rec.set("c.platform", nav.platform);
    rec.set("c.languages", Array.from(nav.languages ?? []));
    rec.set("c.hardware_concurrency", nav.hardwareConcurrency);
    rec.set("c.device_memory", nav.deviceMemory ?? null);
    rec.set("c.plugins", nav.plugins?.length ?? null);
    rec.set("c.mime_types", nav.mimeTypes?.length ?? null);
    rec.set("c.pdf_viewer", (nav as { pdfViewerEnabled?: boolean }).pdfViewerEnabled ?? null);
    rec.set("c.cookie_enabled", nav.cookieEnabled);
    rec.set("c.connection", nav.connection
      ? { rtt: nav.connection.rtt, type: nav.connection.effectiveType, down: nav.connection.downlink }
      : null);
  });
  safe(() => {
    const brands = nav.userAgentData?.brands?.map((b) => b.brand) ?? [];
    rec.set("c.brands", brands);
    rec.set("c.brand_google_chrome", brands.includes("Google Chrome"));
    rec.set("c.brand_headless", brands.some((b) => /Headless/i.test(b)));
    nav.userAgentData
      ?.getHighEntropyValues?.(["platformVersion", "architecture", "model", "fullVersionList", "bitness"])
      .then((v) => rec.set("c.ua_high_entropy", v))
      .catch(() => undefined);
  });
  safe(() => {
    rec.set("c.screen", {
      w: screen.width, h: screen.height, aw: screen.availWidth, ah: screen.availHeight,
      cd: screen.colorDepth,
    });
    rec.set("c.window", {
      iw: innerWidth, ih: innerHeight, ow: outerWidth, oh: outerHeight,
      sx: screenX, sy: screenY, dpr: devicePixelRatio,
    });
  });
  safe(() => rec.set("c.scrollbar_width", scrollbarWidth()));
  safe(() => {
    const mq = (q: string) => matchMedia(q).matches;
    rec.set("c.media", {
      p3: mq("(color-gamut: p3)"),
      srgb: mq("(color-gamut: srgb)"),
      hover: mq("(hover: hover)"),
      fine: mq("(pointer: fine)"),
      coarse: mq("(pointer: coarse)"),
      reducedMotion: mq("(prefers-reduced-motion: reduce)"),
      dark: mq("(prefers-color-scheme: dark)"),
      forcedColors: mq("(forced-colors: active)"),
    });
  });
  safe(() => {
    const v = document.createElement("video");
    const MS = (globalThis as { MediaSource?: { isTypeSupported(t: string): boolean } }).MediaSource;
    rec.set("c.codecs", {
      h264: v.canPlayType('video/mp4; codecs="avc1.42E01E"'),
      aac: v.canPlayType('audio/mp4; codecs="mp4a.40.2"'),
      mseH264: MS ? MS.isTypeSupported('video/mp4; codecs="avc1.42E01E"') : null,
    });
  });
  safe(() => {
    const req = (navigator as { requestMediaKeySystemAccess?: Navigator["requestMediaKeySystemAccess"] })
      .requestMediaKeySystemAccess;
    if (!req) return;
    req
      .call(navigator, "com.widevine.alpha", [
        // Widevine's baseline level (every Widevine CDM has it): naming one keeps Chrome from
        // logging a robustness warning in the host page's console.
        { videoCapabilities: [{ contentType: 'video/mp4; codecs="avc1.42E01E"', robustness: "SW_SECURE_CRYPTO" }] },
      ])
      .then(() => rec.set("c.widevine", true))
      .catch(() => rec.set("c.widevine", false));
  });
  safe(() => {
    const canvas = document.createElement("canvas");
    const gl = canvas.getContext("webgl") as WebGLRenderingContext | null;
    if (!gl) {
      rec.set("c.webgl", null);
      return;
    }
    const ext = gl.getExtension("WEBGL_debug_renderer_info");
    const vendor = ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR);
    const renderer = ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
    rec.set("c.webgl", { vendor: String(vendor), renderer: String(renderer) });
    rec.set("c.webgl_software", /SwiftShader|llvmpipe|Software|Basic Render/i.test(String(renderer)));
  });
  safe(() => {
    const N = (globalThis as { Notification?: { permission: string } }).Notification;
    rec.set("c.notification_permission", N ? N.permission : null);
    navigator.permissions
      ?.query({ name: "notifications" as PermissionName })
      .then((s) => rec.set("c.notification_query", s.state))
      .catch(() => undefined);
  });
  safe(() => {
    const voices = () => rec.set("c.voices", speechSynthesis.getVoices().length);
    voices();
    speechSynthesis.addEventListener?.("voiceschanged", voices);
  });
  safe(() => {
    navigator.mediaDevices
      ?.enumerateDevices()
      .then((d) => {
        const kinds: Record<string, number> = {};
        for (const x of d) kinds[x.kind] = (kinds[x.kind] ?? 0) + 1;
        rec.set("c.media_devices", kinds);
      })
      .catch(() => undefined);
  });
}

function scrollbarWidth(): number {
  const el = document.createElement("div");
  el.style.cssText = "position:absolute;top:-9999px;width:100px;height:100px;overflow:scroll;";
  (document.body ?? document.documentElement).appendChild(el);
  const w = el.offsetWidth - el.clientWidth;
  el.remove();
  return w;
}

// ---------------------------------------------------------------------------------------------
// D: emulation snapshot + change watcher.
// ---------------------------------------------------------------------------------------------

interface EmulationState {
  tz: string;
  tzOffset: number;
  locale: string;
  navLanguage: string;
  iw: number;
  ih: number;
  dpr: number;
  reducedMotion: boolean;
  dark: boolean;
}

function readEmulation(): EmulationState {
  const ro = Intl.DateTimeFormat().resolvedOptions();
  return {
    tz: ro.timeZone,
    tzOffset: new Date().getTimezoneOffset(),
    locale: ro.locale,
    navLanguage: navigator.language,
    iw: innerWidth,
    ih: innerHeight,
    dpr: devicePixelRatio,
    reducedMotion: matchMedia("(prefers-reduced-motion: reduce)").matches,
    dark: matchMedia("(prefers-color-scheme: dark)").matches,
  };
}

export function startEmulationWatch(rec: Recorder): void {
  let prev = readEmulation();
  rec.set("d.initial", prev);
  rec.set("d.locale_mismatch", baseLang(prev.locale) !== baseLang(prev.navLanguage));
  rec.set("d.tz_utc", prev.tz === "UTC" || prev.tz === "Etc/UTC");
  rec.set("d.screen_equals_viewport", screen.width === innerWidth && screen.height === innerHeight);
  rec.set("d.outer_equals_inner", outerWidth === innerWidth && outerHeight === innerHeight);
  // Focus emulation keeps hasFocus() true while the page is hidden.
  every(1_000, () => {
    if (document.hidden && document.hasFocus()) rec.set("d.focus_while_hidden", true);
  });
  let focusEvents = 0;
  for (const t of ["focus", "blur"]) window.addEventListener(t, () => focusEvents++, { passive: true });
  rec.setLazy("d.focus_events", () => focusEvents);

  const watched: Array<keyof EmulationState> = ["tz", "locale", "dpr", "reducedMotion", "dark"];
  every(1_000, () => {
    const cur = readEmulation();
    for (const k of watched) {
      if (cur[k] !== prev[k]) rec.event("d.change", { field: k, from: prev[k], to: cur[k] });
    }
    if (cur.iw !== prev.iw || cur.ih !== prev.ih) {
      rec.event("d.viewport_change", {
        from: [prev.iw, prev.ih], to: [cur.iw, cur.ih], ow: outerWidth, oh: outerHeight,
        sw: screen.width, sh: screen.height, dpr: cur.dpr,
      });
    }
    prev = cur;
  });
}

function baseLang(tag: string): string {
  return (tag || "").toLowerCase().split("-")[0] ?? "";
}
