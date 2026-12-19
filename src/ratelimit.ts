export interface TokenBucketOptions {
  /** Burst size: maximum tokens the bucket can hold. */
  readonly capacity: number;
  /** Continuous refill rate, tokens per second (fractions accrue). */
  readonly refillPerSecond: number;
}

/**
 * A token bucket with an injected clock. Refill is computed lazily from
 * elapsed time, so the math is exact under a fake clock: after half the
 * refill interval the bucket holds exactly half a token and still rejects.
 */
export class TokenBucket {
  readonly #capacity: number;
  readonly #refillPerSecond: number;
  #tokens: number;
  #lastRefillAt: number;

  constructor(options: TokenBucketOptions, now: number) {
    if (!Number.isFinite(options.capacity) || options.capacity <= 0) throw new RangeError("capacity must be a positive finite number");
    if (!Number.isFinite(options.refillPerSecond) || options.refillPerSecond < 0) throw new RangeError("refillPerSecond must be a non-negative finite number");
    this.#capacity = options.capacity;
    this.#refillPerSecond = options.refillPerSecond;
    this.#tokens = options.capacity;
    this.#lastRefillAt = now;
  }

  /** Consume one token if available. Returns true when the action is allowed. */
  tryConsume(now: number): boolean {
    this.#refill(now);
    if (this.#tokens >= 1) {
      this.#tokens -= 1;
      return true;
    }
    return false;
  }

  available(now: number): number {
    this.#refill(now);
    return this.#tokens;
  }

  #refill(now: number): void {
    const elapsedMs = now - this.#lastRefillAt;
    if (elapsedMs <= 0) return;
    this.#tokens = Math.min(this.#capacity, this.#tokens + (elapsedMs / 1000) * this.#refillPerSecond);
    this.#lastRefillAt = now;
  }
}
