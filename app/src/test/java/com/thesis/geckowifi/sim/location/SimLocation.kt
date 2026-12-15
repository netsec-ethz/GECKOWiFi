package com.thesis.geckowifi.sim.location

import com.thesis.geckowifi.location.LocationFix
import com.thesis.geckowifi.location.LocationSource
import com.thesis.geckowifi.sim.clock.MutableClock

/**
 * The device's position: wherever the scenario puts it, with the accuracy it
 * says. [fix] null = no fix (location off, indoors without network location).
 * Each read is stamped with the simulated time.
 */
class SimLocation(private val clock: MutableClock) : LocationSource {

    data class Position(val latitude: Double, val longitude: Double, val accuracyMeters: Float = 10f, val altitude: Double? = null)

    @Volatile var position: Position? = null

    fun moveTo(latitude: Double, longitude: Double, accuracyMeters: Float = 10f, altitude: Double? = null) {
        position = Position(latitude, longitude, accuracyMeters, altitude)
    }

    val fix: LocationFix?
        get() = position?.let { LocationFix(it.latitude, it.longitude, it.altitude, it.accuracyMeters, "sim", clock.millis()) }

    override fun lastKnown(): LocationFix? = fix
    override suspend fun awaitFix(timeoutMs: Long): LocationFix? = fix
}
