package com.thesis.geckowifi.sim.clock

import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset

/**
 * The simulated world's time: it only moves when a test moves it. One
 * instance is shared by everything that judges time (the ViewModel, the
 * engines, the decision cache, onboarding, the map server's map heads), so
 * expiry and validity behave consistently across the whole app.
 *
 * Coroutine time (`delay`, `withTimeout`) is separate and not driven by this.
 */
class MutableClock(
    @Volatile private var now: Instant = Instant.parse("2026-12-15T12:00:00Z"),
    private val zone: ZoneId = ZoneOffset.UTC
) : Clock() {
    override fun instant(): Instant = now
    override fun millis(): Long = now.toEpochMilli()
    override fun getZone(): ZoneId = zone
    override fun withZone(zone: ZoneId): Clock = MutableClock(now, zone)

    fun advance(by: Duration) {
        now = now.plus(by)
    }

    fun set(to: Instant) {
        now = to
    }

    /** Nanoseconds since the epoch, the map head's time base. */
    fun nanos(): Long = now.epochSecond * 1_000_000_000L + now.nano
}
