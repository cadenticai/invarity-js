/**
 * Token buckets, one per key: `take` answers whether this use still fits. Runtime-neutral (a Map and
 * numbers), so the collector's usage metering and the middleware's pace limits share it, on Node and
 * on the edge. Memory stays bounded: past `maxKeys`, the least recently used key is forgotten (it
 * starts full again if it returns).
 */
export class Allowance {
  private readonly buckets = new Map<string, { tokens: number; at: number }>();

  constructor(
    private readonly capacity: number,
    private readonly refillPerMs: number,
    private readonly maxKeys = 100_000,
  ) {}

  take(key: string, now = Date.now()): boolean {
    const b = this.refill(key, now);
    if (b.tokens < 1) return false;
    b.tokens -= 1;
    return true;
  }

  /** Whether `take` would succeed now, without using anything. */
  has(key: string, now = Date.now()): boolean {
    return this.refill(key, now).tokens >= 1;
  }

  private refill(key: string, now: number): { tokens: number; at: number } {
    const prev = this.buckets.get(key);
    const b = prev ? { tokens: Math.min(this.capacity, prev.tokens + (now - prev.at) * this.refillPerMs), at: now } : { tokens: this.capacity, at: now };
    this.buckets.delete(key);
    this.buckets.set(key, b); // most recent last, so the oldest go first when full
    if (this.buckets.size > this.maxKeys) this.buckets.delete(this.buckets.keys().next().value as string);
    return b;
  }
}
