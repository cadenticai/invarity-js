import type { ProbeEvent, Signals } from "@re-detect/shared";

const MAX_EVENTS_PER_ID = 200;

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
  /** Called when an event is recorded, so the transport can flush promptly. */
  onEvent?: () => void;

  set(id: string, value: unknown): void {
    if (this.signals[id] === value) return;
    this.signals[id] = value;
    this.dirty = true;
  }

  inc(id: string, by = 1): void {
    const prev = typeof this.signals[id] === "number" ? (this.signals[id] as number) : 0;
    this.signals[id] = prev + by;
    this.dirty = true;
  }

  max(id: string, value: number): void {
    const prev = this.signals[id];
    if (typeof prev !== "number" || value > prev) {
      this.signals[id] = value;
      this.dirty = true;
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
    return { signals: { ...this.signals }, events };
  }
}

export function round(n: number, digits = 1): number {
  const f = 10 ** digits;
  return Math.round(n * f) / f;
}
