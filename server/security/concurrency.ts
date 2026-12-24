/** Bounded in-flight request limiter. Excess load is rejected (fail closed), not queued. */
export class ConcurrencyLimiter {
  private active = 0;
  readonly max: number;

  constructor(max: number) {
    this.max = Math.max(1, Math.floor(max));
  }

  get inFlight(): number {
    return this.active;
  }

  /** Returns an idempotent release function, or null when the concurrency budget is exhausted. */
  tryAcquire(): (() => void) | null {
    if (this.active >= this.max) return null;
    this.active += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.active = Math.max(0, this.active - 1);
    };
  }
}
