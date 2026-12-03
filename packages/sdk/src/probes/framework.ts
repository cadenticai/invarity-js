/**
 * Family B — artifacts left in the page by automation frameworks (Playwright, Puppeteer,
 * Selenium), by AI browser agents (browser-use, Skyvern, Stagehand) and by REA's own scenario
 * scripts.
 */
import { callOrigin, sameOriginTarget, siblingTarget } from "../provenance.js";
import type { Recorder } from "../recorder.js";
import { every, fnSource, hooks, isNative, referenceGlobalKeys, safe } from "../util.js";

export function startFrameworkProbes(rec: Recorder): void {
  safe(() => watchPlaywrightTargetEvents(rec));
  safe(() => trapPwClock(rec));
  safe(() => checkServiceWorkerOverrides(rec));
  safe(() => trackUserActivation(rec));
  safe(() => hookEvaluateStacks(rec));
  safe(() => checkStaticArtifacts(rec));
  safe(() => watchAgentMarks(rec));
  every(2_000, () => {
    checkServiceWorkerOverrides(rec);
    checkInjectedGlobals(rec);
  });
}

// AI browser agents' own marks in the page (found by reading each agent's source). Globals
// are main-world names only these agents use; Skyvern's are generic-sounding, so two are required.
const AGENT_GLOBALS: Array<[RegExp, string, number]> = [
  [/^__bu(?:N|Last|Obs|Doc)$/, "browser-use", 1],
  [/^__stagehand/, "stagehand", 1],
  [/^(?:globalDomDepthMap|GlobalSkyvernFrameIndex|globalParsedElementCounter|globalOneTimeIncrementElements|globalObserverForDOMIncrement|globalIncrementalJobCount|GlobalEnableAllTextualElements|globalHoverStylesMap)$/, "skyvern", 2],
];
// DOM marks: browser-use 1.x's action highlight, browser-use 0.x's highlight container and ids,
// Stagehand's screenshot masks.
const AGENT_ATTRS: Record<string, string> = {
  "data-browser-use-interaction-highlight": "browser-use",
  "browser-user-highlight-id": "browser-use",
  "data-stagehand-mask-root": "stagehand",
  "data-stagehand-mask": "stagehand",
  "data-stagehand-style": "stagehand",
};
const AGENT_IDS: Record<string, string> = { "playwright-highlight-container": "other" };

const reportedAgents = new Set<string>();
function agentMark(rec: Recorder, agent: string, kind: string, key: string): void {
  const k = `${agent}:${key}`;
  if (reportedAgents.has(k)) return;
  reportedAgents.add(k);
  rec.event("b.agent_artifact", { agent, kind, key: key.slice(0, 64) });
}

function checkAgentGlobals(rec: Recorder, keys: string[]): void {
  for (const [re, agent, needed] of AGENT_GLOBALS) {
    const hits = keys.filter((k) => re.test(k));
    if (hits.length >= needed) agentMark(rec, agent, "global", hits.slice(0, 3).join(","));
  }
  if ((document as unknown as Record<string, unknown>).__buWatched !== undefined) agentMark(rec, "browser-use", "global", "document.__buWatched");
}

function inspectAgentNode(rec: Recorder, n: Node): void {
  if (n.nodeType !== 1) return;
  const el = n as Element;
  const byId = AGENT_IDS[el.id];
  if (byId) agentMark(rec, byId, "dom", `#${el.id}`);
  for (const attr in AGENT_ATTRS) if (el.hasAttribute(attr)) agentMark(rec, AGENT_ATTRS[attr]!, "dom", attr);
}

// Overlays land as direct children of <html> or <body>; marks as attributes anywhere (filtered by
// name, so ordinary page mutations never reach the callback).
function watchAgentMarks(rec: Recorder): void {
  const children = new MutationObserver((records) => {
    for (const r of records) r.addedNodes.forEach((n) => inspectAgentNode(rec, n));
  });
  const attrs = new MutationObserver((records) => {
    for (const r of records) inspectAgentNode(rec, r.target);
  });
  const observe = () => {
    children.observe(document.documentElement, { childList: true });
    if (document.body) children.observe(document.body, { childList: true });
    attrs.observe(document.documentElement, { subtree: true, attributes: true, attributeFilter: Object.keys(AGENT_ATTRS) });
  };
  observe();
  if (!document.body) document.addEventListener("DOMContentLoaded", () => safe(observe), { once: true });
}

// Playwright's injected script dispatches these (composed, bubbling) before every element action
// (`_markAsTargetElement`) and during aria snapshots. No page code uses these names.
function watchPlaywrightTargetEvents(rec: Recorder): void {
  for (const type of ["__playwright_mark_target__", "__playwright_reset_targets__"]) {
    document.addEventListener(
      type,
      (e) => rec.event("b.pw_target_event", { type, trusted: e.isTrusted }),
      { capture: true },
    );
  }
}

// Playwright's UtilityScript reads `globalThis.__pwClock` whenever it is instantiated in the main
// world (every main-world evaluate). A getter on the page's global observes that read.
function trapPwClock(rec: Recorder): void {
  if (Object.prototype.hasOwnProperty.call(window, "__pwClock")) {
    rec.set("b.pw_clock_present", true);
    return;
  }
  Object.defineProperty(window, "__pwClock", {
    configurable: true,
    enumerable: false,
    get() {
      rec.event("b.pw_clock_read");
      return undefined;
    },
    set(value) {
      rec.event("b.pw_clock_write");
      Object.defineProperty(window, "__pwClock", { value, writable: true, configurable: true });
    },
  });
}

// Playwright's serviceWorkers:"block" replaces `register` with a non-native async function;
// REA's connect-mode policy installs its own wrapper tagged with `rea-service-workers-<uuid>`
// and a `rea-restore-<uuid>` global. Both can appear mid-session, so this runs periodically.
function checkServiceWorkerOverrides(rec: Recorder): void {
  const container = navigator.serviceWorker as (ServiceWorkerContainer & Record<string, unknown>) | undefined;
  if (!container) return;
  const own = Object.prototype.hasOwnProperty.call(container, "register");
  const reg = container.register as unknown;
  const proto = (globalThis as unknown as { ServiceWorkerContainer?: { prototype: Record<string, unknown> } })
    .ServiceWorkerContainer?.prototype;
  const protoReg = proto ? Object.getOwnPropertyDescriptor(proto, "register")?.value : undefined;
  const regNative = isNative(reg);
  const protoNative = protoReg === undefined ? true : isNative(protoReg);
  if (own) rec.set("b.sw_register_own_property", true);
  if (!regNative) {
    rec.set("b.sw_register_non_native", true);
    rec.set("b.sw_register_source_head", fnSource(reg).slice(0, 160));
  }
  if (!protoNative) rec.set("b.sw_proto_register_non_native", true);
  if (typeof reg === "function") {
    const tags = Object.getOwnPropertySymbols(reg)
      .map((s) => s.description ?? "")
      .filter((d) => d.startsWith("rea-"));
    if (tags.length) rec.set("b.rea_sw_symbol", tags[0]);
  }
  for (const key of Object.getOwnPropertyNames(globalThis)) {
    if (key.startsWith("rea-restore-") || key.startsWith("rea-")) {
      rec.set("b.rea_global", key.replace(/[0-9a-f-]{8,}$/i, "*"));
    }
  }
}

// Runtime.callFunctionOn{userGesture:true} (every Playwright evaluate) grants user activation
// without any trusted input event reaching the page.
function trackUserActivation(rec: Recorder): void {
  let trusted = 0;
  const onInput = (e: Event) => {
    if (e.isTrusted) trusted++;
  };
  for (const type of ["pointerdown", "mousedown", "keydown", "touchstart", "click"]) {
    window.addEventListener(type, onInput, { capture: true, passive: true });
  }
  const ua = (navigator as { userActivation?: { hasBeenActive: boolean } }).userActivation;
  if (!ua) return;
  every(1_000, () => {
    if (ua.hasBeenActive && trusted === 0) rec.set("b.activation_without_trusted_input", true);
  });
}

// Main-world evaluations by automation frameworks leave recognizable frames. We sample the
// stack inside a few APIs that REA's scenario captures call (storage, history, navigation
// timing) and that agents' evaluate scripts use to read pages (querySelectorAll, innerText,
// document.title: chrome-devtools-mcp's evaluate_script, Puppeteer's page.evaluate), and inside the
// page's same-origin API calls (fetch, XHR). Proxies keep the wrapped functions native-looking for
// page code. Each API has its own budget, so a page that calls querySelectorAll in a loop cannot
// starve the others.
//
// Two readings of each sampled stack:
// - provenance (generic, provenance.ts): the call chain started outside any script the page loaded
//   (no URL: CDP evaluate from any tool, the DevTools console) → `b.injected_call`;
// - the framework's own frame names, as a hint of which tool it was → `b.eval_stack`.
// Only names that appear in the frameworks' own evaluation frames: a bare "playwright" would also
// match any page script served from a URL that contains the word.
const EVAL_FRAME_RE = /UtilityScript|eval at evaluate|__playwright_evaluation_script__|__puppeteer_evaluation_script__|pptr:/;
const BUDGET_PER_SECOND = 10;

function sampledStack(): string {
  const limit = Error.stackTraceLimit;
  try {
    // Deep enough to reach the chain's real start through framework and library frames.
    Error.stackTraceLimit = 100;
    return new Error().stack ?? "";
  } catch {
    return "";
  } finally {
    Error.stackTraceLimit = limit;
  }
}

function hookEvaluateStacks(rec: Recorder): void {
  const budgets: Record<string, number> = {};
  every(1_000, () => {
    for (const k in budgets) budgets[k] = BUDGET_PER_SECOND;
  });
  const inspect = (api: string, kind: "read" | "api") => {
    if ((budgets[api] ??= BUDGET_PER_SECOND) <= 0) return;
    budgets[api]--;
    const stack = sampledStack();
    const fw = EVAL_FRAME_RE.exec(stack);
    if (fw) {
      const frame = stack.split("\n").find((l) => EVAL_FRAME_RE.test(l)) ?? "";
      rec.event("b.eval_stack", { api, frame: frame.trim().slice(0, 160) });
    }
    const origin = callOrigin(stack);
    if (origin === "injected") rec.event("b.injected_call", { api, kind });
    else if (origin === "extension") rec.event("b.extension_call", { api, kind });
  };
  const wrap = <T extends object>(owner: T, key: keyof T & string, before: (args: unknown[], self: unknown) => void) => {
    const original = owner[key] as unknown;
    if (typeof original !== "function") return;
    owner[key] = new Proxy(original, {
      apply(target, thisArg, args) {
        try {
          before(args, thisArg);
        } catch {
          /* observation never breaks the call */
        }
        return Reflect.apply(target as (...a: unknown[]) => unknown, thisArg, args);
      },
    }) as T[keyof T & string];
  };
  const wrapGetter = (proto: object, key: string, api: string) => {
    const desc = Object.getOwnPropertyDescriptor(proto, key);
    if (!desc?.get) return;
    const get = desc.get;
    Object.defineProperty(proto, key, {
      ...desc,
      get: new Proxy(get, {
        apply(target, thisArg, args) {
          inspect(api, "read");
          return Reflect.apply(target, thisArg, args);
        },
      }),
    });
  };
  const read = (api: string) => () => inspect(api, "read");
  // The site's own API: same-origin calls only (third-party calls say nothing about this site).
  const apiCall = (api: string, target: unknown) => {
    const same = sameOriginTarget(target, location.href);
    // A sibling host under the cookie domain (api.example.com for www.example.com) reads the same
    // verdict, so its calls keep it fresh too; only same-origin calls are checked for provenance.
    if (same || (hooks.cookieDomain && siblingTarget(target, hooks.cookieDomain))) hooks.apiCall?.();
    if (same) inspect(api, "api");
  };
  wrap(Storage.prototype, "getItem", read("Storage.getItem"));
  wrap(Performance.prototype, "getEntriesByType", read("Performance.getEntriesByType"));
  wrap(window, "fetch", (args) => apiCall("fetch", args[0]));
  const xhrTargets = new WeakMap<object, unknown>();
  wrap(XMLHttpRequest.prototype, "open", (args, self) => {
    if (self && typeof self === "object") xhrTargets.set(self, args[1]);
  });
  wrap(XMLHttpRequest.prototype, "send", (_args, self) => {
    if (self && typeof self === "object") apiCall("XMLHttpRequest.send", xhrTargets.get(self));
  });
  wrap(Document.prototype, "querySelectorAll", read("Document.querySelectorAll"));
  wrap(Element.prototype, "querySelectorAll", read("Element.querySelectorAll"));
  wrapGetter(History.prototype, "length", "History.length");
  wrapGetter(HTMLElement.prototype, "innerText", "HTMLElement.innerText");
  wrapGetter(Document.prototype, "title", "Document.title");
}

const AUTOMATION_GLOBAL_RE =
  /^(cdc_|\$cdc_|__playwright|__pw|__puppeteer|__selenium|__webdriver|__driver|__fxdriver|_Selenium|callPhantom|_phantom|__nightmare|domAutomation|__lastWatirAlert|__stagehand|__browser_?use|browserUse|skyvern|__REA|rea-)/i;

let reportedGlobals = new Set<string>();

function checkInjectedGlobals(rec: Recorder): void {
  const reference = referenceGlobalKeys();
  const keys = Object.getOwnPropertyNames(window);
  let unknown = 0;
  checkAgentGlobals(rec, keys);
  for (const k of keys) {
    if (reference && !reference.has(k)) unknown++;
    if (AUTOMATION_GLOBAL_RE.test(k) && k !== "__pwClock" && !reportedGlobals.has(k)) {
      reportedGlobals.add(k);
      rec.event("b.automation_global", { key: k.slice(0, 64) });
    }
  }
  for (const k of Object.keys(document)) {
    if (/^\$?cdc_|\$wdc_/.test(k) && !reportedGlobals.has(`document.${k}`)) {
      reportedGlobals.add(`document.${k}`);
      rec.event("b.automation_global", { key: `document.${k.slice(0, 48)}` });
    }
  }
  rec.set("b.extra_global_count", unknown);
}

// Functions commonly patched by stealth plugins and init scripts.
function checkStaticArtifacts(rec: Recorder): void {
  rec.set("b.webdriver", (navigator as { webdriver?: boolean }).webdriver === true);
  const targets: Array<[string, unknown]> = [];
  const add = (name: string, get: () => unknown) => safe(() => targets.push([name, get()]));
  const getter = (proto: object | undefined, key: string) =>
    proto ? Object.getOwnPropertyDescriptor(proto, key)?.get : undefined;
  add("Function.prototype.toString", () => Function.prototype.toString);
  add("fetch", () => window.fetch);
  add("XMLHttpRequest.open", () => XMLHttpRequest.prototype.open);
  add("addEventListener", () => EventTarget.prototype.addEventListener);
  add("navigator.webdriver", () => getter(Navigator.prototype, "webdriver"));
  add("navigator.userAgent", () => getter(Navigator.prototype, "userAgent"));
  add("navigator.languages", () => getter(Navigator.prototype, "languages"));
  add("navigator.plugins", () => getter(Navigator.prototype, "plugins"));
  add("navigator.hardwareConcurrency", () => getter(Navigator.prototype, "hardwareConcurrency"));
  add("navigator.permissions.query", () => navigator.permissions?.query);
  add("Date.getTimezoneOffset", () => Date.prototype.getTimezoneOffset);
  add("Intl.DateTimeFormat.resolvedOptions", () => Intl.DateTimeFormat.prototype.resolvedOptions);
  add("HTMLCanvasElement.toDataURL", () => HTMLCanvasElement.prototype.toDataURL);
  add("WebGLRenderingContext.getParameter", () => WebGLRenderingContext.prototype.getParameter);
  add("Notification.permission", () =>
    getter((globalThis as { Notification?: { prototype: object } }).Notification, "permission"));
  const nonNative = targets.filter(([, fn]) => fn !== undefined && !isNative(fn)).map(([n]) => n);
  rec.set("b.non_native_functions", nonNative);
  checkInjectedGlobals(rec);
}
