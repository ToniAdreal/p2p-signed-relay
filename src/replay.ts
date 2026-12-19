/**
 * Replay window: remembers (sender, nonce) pairs for a retention period
 * and reports repeats. Peek and record are separate so the relay can
 * check replay before rate limiting without burning the nonce of a
 * message that ends up rate-limited: only accepted messages are recorded,
 * so a sender may retry the same envelope after its bucket refills.
 */
export class ReplayWindow {
  readonly #retentionMs: number;
  readonly #seen = new Map<string, number>(); // `${from}\n${nonce}` -> envelope ts

  constructor(retentionMs: number) {
    if (!Number.isFinite(retentionMs) || retentionMs <= 0) throw new RangeError("retentionMs must be a positive finite number");
    this.#retentionMs = retentionMs;
  }

  has(from: string, nonce: string, now: number): boolean {
    this.#prune(now);
    return this.#seen.has(`${from}\n${nonce}`);
  }

  record(from: string, nonce: string, ts: number): void {
    this.#seen.set(`${from}\n${nonce}`, ts);
  }

  get size(): number {
    return this.#seen.size;
  }

  #prune(now: number): void {
    for (const [key, ts] of this.#seen) {
      if (now - ts > this.#retentionMs) this.#seen.delete(key);
    }
  }
}
