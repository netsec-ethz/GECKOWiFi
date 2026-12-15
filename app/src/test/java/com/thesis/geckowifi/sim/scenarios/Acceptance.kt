package com.thesis.geckowifi.sim.scenarios

import com.thesis.geckowifi.data.model.VerificationState
import com.thesis.geckowifi.sim.record.Invariants
import com.thesis.geckowifi.sim.record.Recorder
import com.thesis.geckowifi.sim.record.ScenarioReport
import com.thesis.geckowifi.sim.world.SimWorld
import com.thesis.geckowifi.discovery.ObservedHop
import com.thesis.geckowifi.ui.CheckDetail
import com.thesis.geckowifi.ui.CheckFailure
import com.thesis.geckowifi.ui.VerificationViewModel
import com.thesis.geckowifi.verification.HopVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue

/**
 * An acceptance test in Given / When / Then form, run in a fresh [SimWorld].
 * After `then`, the invariants ([Invariants]) are checked on the whole
 * recording, so every scenario also tests the app's general security claims.
 *
 * ```
 * @Test fun `S1 clone with its own key is a conflict`() = acceptance {
 *     lateinit var airport: Airport
 *     given { airport = airport(); airport.evilTwin() }
 *     whenUser { opensApp(); tapsNetwork(Airport.SSID, Airport.TWIN_BSSID) }
 *     then { verdict shouldBe CONFLICT; warningShown shouldBe true }
 * }
 * ```
 *
 * Every attack gets a control: the same scenario against the genuine party,
 * expected VERIFIED, so an app that always warns doesn't pass.
 */
fun acceptance(mobileData: Boolean = true, sdkInt: Int = 36, block: Scenario.() -> Unit) {
    SimWorld(mobileData, sdkInt = sdkInt).use { world ->
        try {
            Scenario(world).block()
            Invariants.assertHold(world.recorder, world.invariantContext)
        } catch (e: Throwable) {
            ScenarioReport.write(world, e)
            throw e
        }
        ScenarioReport.write(world, null)
    }
}

/** [acceptance] on a phone with mobile data and on the WiFi-only tablet. */
fun onBothDevices(block: Scenario.() -> Unit) {
    acceptance(mobileData = true, block = block)
    acceptance(mobileData = false, block = block)
}

class Scenario(val world: SimWorld) {
    /** Builds the world: map, access points, portals, where the device is. */
    fun given(block: SimWorld.() -> Unit) = world.block()

    /** What the user (and the world) does, in order. */
    fun whenUser(block: SimWorld.() -> Unit) = world.block()

    /** What the app must show. */
    fun then(block: Outcome.() -> Unit) = Outcome(world).block()
}

/** What the app shows at the end of a scenario, with assertions that print the recording on failure. */
class Outcome(val world: SimWorld) {
    val recording: Recorder get() = world.recorder
    val device: String get() = if (world.mobileData) "phone" else "WiFi-only tablet"

    /** The status card's verdict. */
    val verdict: VerificationState? get() = world.verdict
    val reason: String? get() = world.reason
    val warningShown: Boolean get() = world.warningShown

    /** The check the last action published. */
    val lastCheck: CheckDetail
        get() = recording.episodes.lastOrNull { it.checks.isNotEmpty() }?.checks?.last()
            ?: throw AssertionError("no check was published\n${recording.summary()}")

    /** The check's hops with their verdicts, in order. */
    val hops: List<HopVerdict> get() = lastCheck.hops

    /** The hop that made the check a CONFLICT, if one did. */
    val conflictingHop: ObservedHop? get() = hops.firstOrNull { it.result?.state == VerificationState.CONFLICT }?.hop

    /** Why the last check failed, if it did (couldn't join, portal broke, location too poor). */
    val failure: CheckFailure? get() = lastCheck.failure

    /** Whether the last check judged with a saved map answer. */
    val usedSavedAnswer: Boolean get() = lastCheck.result.savedAt != null

    /** Reads the app's state on its main thread. */
    fun <T> inApp(read: VerificationViewModel.() -> T): T = world.onMain { world.app.read() }

    /** Where the checked portal's HTTPS hops presented which key (SPKI hashes). */
    val presentedKeys: List<String> get() = lastCheck.hops.mapNotNull { it.hop.presentedSpkiHash }

    infix fun <T> T.shouldBe(expected: T) = assertEquals("($device) ${context()}", expected, this)

    fun reasonContains(text: String) =
        assertTrue("($device) reason \"$reason\" doesn't mention \"$text\"\n${recording.summary()}", reason?.contains(text, ignoreCase = true) == true)

    fun expect(what: String, condition: Boolean) = assertTrue("($device) $what\n${context()}", condition)

    private fun context() = "reason: $reason\n${recording.summary()}"
}
