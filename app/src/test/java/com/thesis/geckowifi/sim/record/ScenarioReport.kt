package com.thesis.geckowifi.sim.record

import com.thesis.geckowifi.BuildConfig
import com.thesis.geckowifi.data.model.VerificationState
import com.thesis.geckowifi.sim.enterprise.EnterpriseLog
import com.thesis.geckowifi.sim.map.MapBehaviour
import com.thesis.geckowifi.sim.world.SimWorld
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.File

/**
 * Writes one JSON line per scenario run (a test, on one device; tests that
 * loop over variants write one line per variant) to
 * `app/build/sim-report/<flavor>.jsonl`: what the app concluded, what it
 * showed, where passwords went, and whether the scenario's assertions and the
 * invariants held. `lab/sim/report.py` turns the lines into the report for
 * `evidence/eval-runs/` and the appendix table.
 */
object ScenarioReport {

    private val file: File = File(System.getProperty("sim.report.dir") ?: "build/sim-report", "${BuildConfig.FLAVOR}.jsonl")
        .also { it.parentFile.mkdirs(); it.delete() }

    private val variants = HashMap<String, Int>()

    /** The test method that is running: the outermost frame of a `*Test` class in the scenarios package (not a helper it calls). */
    private fun currentTest(): Pair<String, String> {
        val frame = Thread.currentThread().stackTrace.lastOrNull {
            it.className.startsWith("com.thesis.geckowifi.sim.scenarios.") && it.className.endsWith("Test")
        }
        return (frame?.className?.substringAfterLast('.') ?: "?") to (frame?.methodName ?: "?")
    }

    @Synchronized
    fun write(world: SimWorld, failure: Throwable?) {
        val (testClass, test) = currentTest()
        val device = if (world.mobileData) "phone" else "tablet"
        val variant = variants.merge("$testClass/$test/$device", 1, Int::plus)!!
        val episodes = world.recorder.episodes
        val checks = episodes.flatMap { it.checks }
        val last = runCatching { world.onMain { world.app.current } }.getOrNull()
        val events = episodes.flatMap { it.enterprise }
        val line = buildJsonObject {
            put("class", testClass)
            put("test", test)
            put("id", Regex("""^([A-Z]+\d+[a-z]?)\b""").find(test)?.groupValues?.get(1) ?: "")
            put("device", device)
            put("variant", variant)
            put("sdk", world.sdkInt)
            put("passed", failure == null)
            failure?.let { put("error", (it.message ?: it.toString()).lineSequence().first().take(300)) }
            put("verdict", last?.result?.state?.name)
            put("failure", last?.failure?.name)
            put("reason", last?.result?.reason)
            put("warning", runCatching { world.warningShown }.getOrDefault(false))
            // Whether the full-screen warning came up at any point (the simulated user never dismisses it).
            put("warningRaised", episodes.any { it.after.pendingWarning != null })
            put("checks", buildJsonArray {
                checks.forEach { c ->
                    add(buildJsonObject {
                        put("ssid", c.ssid); put("bssid", c.bssid)
                        put("state", c.result.state.name); put("failure", c.failure?.name)
                        put("savedAnswer", c.result.savedAt != null)
                        put("enterprise", c.isEnterprise)
                        c.hops.firstOrNull { it.result?.state == VerificationState.CONFLICT }?.let {
                            put("conflictingHop", it.hop.index); put("conflictingHost", it.hop.host)
                        }
                    })
                }
            })
            put("mapBehaviours", JsonArray(episodes.flatMap { it.mapAnswers }.map { it.behaviour }
                .filter { it != MapBehaviour.Honest }.map { it.toString() }.distinct().map(::JsonPrimitive)))
            put("onboardingSessions", events.count { it is EnterpriseLog.SessionOpened })
            put("profilesInstalled", events.count { it is EnterpriseLog.Installed })
            put("passwordsSentTo", JsonArray(events.filterIsInstance<EnterpriseLog.PasswordSent>().map { JsonPrimitive(it.server.name) }))
            put("passwordsWithheld", events.count { it is EnterpriseLog.PasswordWithheld })
            put("episodes", episodes.size)
        }
        file.appendText(line.toString() + "\n")
    }
}
