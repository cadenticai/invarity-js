// Logging and the connection to Reguard, shared by reguard() and the fetch helpers. Runtime-neutral.
// The log reports changes (failing, then recovered), never one line per request.
import type { LoggerLike } from "./config.js";

export interface Log {
  warn(message: string): void;
  error(message: string): void;
  info(message: string): void;
  debug(message: string): void;
  /** Logs `message` the first time `kind` comes up in this process. */
  once(kind: string, level: "warn" | "error" | "info", message: string): void;
  readonly debugging: boolean;
}

// Messages logged once per logger: several reguard() instances writing to the console say a thing
// once, a custom logger still hears it, and a silenced instance (logger: false) uses nothing up.
const seenBy = new WeakMap<object, Set<string>>();

export function makeLog(logger: LoggerLike | false | undefined, debugging: boolean): Log {
  const out: LoggerLike | null = logger === false ? null : (logger ?? console);
  let seen = out ? seenBy.get(out) : undefined;
  if (out && !seen) {
    seen = new Set<string>();
    seenBy.set(out, seen);
  }
  const say = (level: "warn" | "error" | "info" | "debug", message: string) => {
    if (!out) return;
    const fn = (level === "debug" ? (out.debug ?? out.info ?? out.warn) : level === "info" ? (out.info ?? out.warn) : out[level]) as (m: string) => void;
    try {
      fn.call(out, `[reguard] ${message}`);
    } catch {
      /* a broken logger never breaks the app */
    }
  };
  return {
    warn: (m) => say("warn", m),
    error: (m) => say("error", m),
    info: (m) => say("info", m),
    debug: (m) => {
      if (debugging) say("debug", m);
    },
    once: (kind, level, m) => {
      if (!seen || seen.has(kind)) return;
      seen.add(kind);
      say(level, m);
    },
    debugging,
  };
}

export type HealthState = "ok" | "failing" | "rejected" | "paused";

/** How long summaries stay paused after Reguard answers 429 (the plan's monthly limit). Browsers wait as long. */
export const PAUSE_MS = 60 * 60_000;
/** How long before summaries are tried again after Reguard rejects the key. */
export const REJECTED_RETRY_MS = 5 * 60_000;

/**
 * What the server's own authenticated calls to Reguard (request summaries) last saw. Only these
 * drive `failOpen`: nothing a visitor sends can make them fail. While Reguard is unreachable,
 * rejects the key or is paused for the plan's limit, `require` routes stay open (a visitor can't
 * get a fresh verdict then, and denying everyone would turn Reguard's outage into yours).
 */
export class Health {
  state: HealthState = "ok";
  since: number;
  lastError: string | undefined;
  private pausedUntil = 0;
  private retryAt = 0;

  constructor(
    private readonly log: Log,
    private readonly now: () => number = Date.now,
  ) {
    this.since = now();
  }

  private move(state: HealthState, error?: string): void {
    if (state !== this.state) this.since = this.now();
    this.state = state;
    this.lastError = error;
  }

  ok(): void {
    if (this.state !== "ok") this.log.info("reaching Reguard again: summaries and require routes are back to normal");
    this.move("ok");
  }

  failing(error: string): void {
    if (this.state === "ok") this.log.warn(`can't reach Reguard (${error}): summaries are dropped and require routes stay open until it answers`);
    this.move("failing", error);
  }

  rejected(status: number): void {
    if (this.state !== "rejected")
      this.log.error(
        `Reguard rejected REGUARD_KEY (HTTP ${status}): it is wrong or was rotated. Copy the current key from the dashboard (Settings, Site key). Verdicts won't verify and require routes stay open until it is fixed.`,
      );
    this.retryAt = this.now() + REJECTED_RETRY_MS;
    this.move("rejected", `HTTP ${status}`);
  }

  paused(): void {
    if (this.state !== "paused") this.log.warn("your plan's monthly requests are used up: summaries are paused for an hour and require routes stay open (browsers stop starting too). Upgrade under Billing.");
    this.pausedUntil = this.now() + PAUSE_MS;
    this.move("paused", "HTTP 429");
  }

  /** Whether a batch may be sent now (not while paused or waiting after a rejection). */
  canSend(): boolean {
    const now = this.now();
    return now >= this.pausedUntil && now >= this.retryAt;
  }

  /** `require` routes are not enforced while this is true. */
  get failOpen(): boolean {
    return this.state !== "ok";
  }
}
