package io.github.j0ey17.bypass.core;

import java.util.function.BooleanSupplier;

/** Interruptible fixed-rate request limiter. */
public final class RateLimiter {

    private final long intervalNanos;
    private long nextAtNanos;

    public RateLimiter(double ratePerSecond, int delayMs) {
        double intervalSeconds = (ratePerSecond > 0 ? 1.0 / ratePerSecond : 0.0)
                + Math.max(0, delayMs) / 1000.0;
        if (Double.isNaN(intervalSeconds) || Double.isInfinite(intervalSeconds) || intervalSeconds <= 0) {
            this.intervalNanos = 0L;
        } else {
            double nanos = intervalSeconds * 1_000_000_000.0;
            this.intervalNanos = nanos > Long.MAX_VALUE ? Long.MAX_VALUE : (long) nanos;
        }
        this.nextAtNanos = 0L;
    }

    /**
     * Sleeps until the next slot. Returns false if stopped/interrupted before the slot.
     */
    public boolean waitIfNeeded(BooleanSupplier stopRequested) {
        if (intervalNanos <= 0) {
            return !stopRequested.getAsBoolean() && !Thread.currentThread().isInterrupted();
        }
        long now = System.nanoTime();
        long waitNanos = Math.max(0L, nextAtNanos - now);
        nextAtNanos = Math.max(now, nextAtNanos) + intervalNanos;
        if (waitNanos <= 0) {
            return !stopRequested.getAsBoolean() && !Thread.currentThread().isInterrupted();
        }
        long deadline = now + waitNanos;
        while (true) {
            if (stopRequested.getAsBoolean() || Thread.currentThread().isInterrupted()) {
                return false;
            }
            long remaining = deadline - System.nanoTime();
            if (remaining <= 0) {
                return true;
            }
            long chunk = Math.min(remaining, 100_000_000L);
            try {
                Thread.sleep(chunk / 1_000_000L, (int) (chunk % 1_000_000L));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
    }
}
