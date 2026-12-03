import type { ProbeEvent, Signals } from "@re-detect/shared";

const MAX_EVENTS_PER_ID = 200;

/**
 * Whether a value says something happened: true, a positive number, a non-empty string or list.
 * A clean browser's `false`, `0` and empty lists are context, not news.
 */
export function positive(v: unknown): boolean {
  if (v === true) return true;
  if (typeof v === "number") return v > 0;
  if (typeof v === "string") return v !== "";
  if (Array.isArray(v)) return v.length > 0;
  return v !== null && typeof v === "object";
}

/**
 * Accumulates probe output between beacons. Callbacks into the recorder can run inside
 * inspector serialization (probe A1), so every method must be cheap and must never throw.
 */
export class Recorder {
  readonly signals: Signals = {};
  private events: ProbeEvent[] = [];
  private readonly perId = new Map<string, number>();
  private readonly lazy = new Map<string, () => unknown>();
  dirty = false;
  /** Something a rule reads turned up since the last snapshot (quiet mode, see `watch`). */
  news = false;
  private newsIds?: Set<string>;
  /** Called when an event is recorded, so the transport can flush promptly (heartbeat mode). */
  onEvent?: () => void;
  /** Called when news is recorded (quiet mode). */
  onNews?: () => void;

  /** Quiet mode: these signal and event ids are news; everything else waits for the next report. */
  watch(ids: string[]): void {
    this.newsIds = new Set(ids);
    for (const [id, v] of Object.entries(this.signals)) if (this.newsIds.has(id) && positive(v)) this.mark();
  }

  private mark(): void {
    this.news = true;
    try {
      this.onNews?.();
    } catch {
      /* never let transport scheduling break a probe */
    }
  }

  private changed(id: string, value: unknown): void {
    this.dirty = true;
    if (this.newsIds?.has(id) && positive(value)) this.mark();
  }

  set(id: string, value: unknown): void {
    if (this.signals[id] === value) return;
    this.signals[id] = value;
    this.changed(id, value);
  }

  inc(id: string, by = 1): void {
    const prev = typeof this.signals[id] === "number" ? (this.signals[id] as number) : 0;
    this.signals[id] = prev + by;
    this.changed(id, prev + by);
  }

  max(id: string, value: number): void {
    const prev = this.signals[id];
    if (typeof prev !== "number" || value > prev) {
      this.signals[id] = value;
      this.changed(id, value);
    }
  }

  /** Value computed only when a beacon is built (does not mark the recorder dirty). */
  setLazy(id: string, fn: () => unknown): void {
    this.lazy.set(id, fn);
  }

  event(id: string, data?: Record<string, unknown>): void {
    const n = (this.perId.get(id) ?? 0) + 1;
    this.perId.set(id, n);
    this.inc(`count.${id}`);
    if (n > MAX_EVENTS_PER_ID) return;
    this.events.push(data === undefined ? { id, t: round(performance.now()) } : { id, t: round(performance.now()), data });
    this.dirty = true;
    if (this.newsIds?.has(id)) this.mark();
    try {
      this.onEvent?.();
    } catch {
      /* never let transport scheduling break a probe */
    }
  }

  snapshot(): { signals: Signals; events: ProbeEvent[] } {
    for (const [id, fn] of this.lazy) {
      try {
        this.signals[id] = fn();
      } catch {
        /* lazy values are best-effort */
      }
    }
    const events = this.events;
    this.events = [];
    this.dirty = false;
    this.news = false;
    return { signals: { ...this.signals }, events };
  }
}

export function round(n: number, digits = 1): number {
  const f = 10 ** digits;
  return Math.round(n * f) / f;
}
