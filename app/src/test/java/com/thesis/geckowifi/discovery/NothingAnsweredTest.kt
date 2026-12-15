package com.thesis.geckowifi.discovery

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLHandshakeException

/** Which probe failures mean "nothing answered" (a broken portal) and which mean something did. */
class NothingAnsweredTest {

    @Test
    fun refusedNoRouteAndNoDns_areNothingAnswered() {
        assertTrue(RedirectProbeSource.nothingAnswered(ConnectException("refused")))
        assertTrue(RedirectProbeSource.nothingAnswered(NoRouteToHostException()))
        assertTrue(RedirectProbeSource.nothingAnswered(UnknownHostException("login.example")))
        assertTrue(RedirectProbeSource.nothingAnswered(IOException("wrapped", ConnectException("refused"))))
    }

    @Test
    fun timeoutsAndTlsFailures_areNot() {
        // Something answered, or may have: possibly only differently for the probe.
        assertFalse(RedirectProbeSource.nothingAnswered(SocketTimeoutException("connect timed out")))
        assertFalse(RedirectProbeSource.nothingAnswered(SSLHandshakeException("handshake failed")))
        assertFalse(RedirectProbeSource.nothingAnswered(IOException("unexpected end of stream")))
    }
}
