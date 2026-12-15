package com.thesis.geckowifi.sim.pki

import okhttp3.tls.HeldCertificate
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Base64
import java.util.Date

/**
 * Keys and certificates for the simulated world: portal sites, RADIUS
 * servers and their CAs, the onboarding server, the map server's signing key.
 * Everything is made fresh per call, so a test never shares keys with another
 * by accident; a scenario keeps what it made.
 *
 * Validity is fixed around [VALID_FROM]..[VALID_UNTIL] rather than "now", so
 * chains validate at the simulated clock's time, whatever the real date is.
 */
object TestPki {
    val VALID_FROM: Instant = Instant.parse("2020-01-01T00:00:00Z")
    val VALID_UNTIL: Instant = Instant.parse("2040-01-01T00:00:00Z")

    /** A P-256 key pair, as the map server signs with. */
    fun ecKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    /** A CA certificate named [commonName], allowed to sign leaves (and [intermediates] levels below). */
    fun ca(commonName: String, intermediates: Int = 0): HeldCertificate =
        HeldCertificate.Builder()
            .commonName(commonName)
            .certificateAuthority(intermediates)
            .validityInterval(VALID_FROM.toEpochMilli(), VALID_UNTIL.toEpochMilli())
            .build()

    /**
     * A server certificate for [dnsNames] (the first is also the CN), signed by
     * [issuer], or self-signed when null. Portal sites need no CA (the app
     * compares keys); RADIUS servers do (the supplicant checks the chain).
     */
    fun server(vararg dnsNames: String, issuer: HeldCertificate? = null): HeldCertificate {
        require(dnsNames.isNotEmpty()) { "a server certificate needs a name" }
        return HeldCertificate.Builder()
            .commonName(dnsNames.first())
            .apply { dnsNames.forEach { addSubjectAlternativeName(it) } }
            .validityInterval(VALID_FROM.toEpochMilli(), VALID_UNTIL.toEpochMilli())
            .apply { if (issuer != null) signedBy(issuer) }
            .build()
    }

    /** SHA-256 over the certificate's SPKI, base64: what GeoCerts and realm records pin. */
    fun spkiSha256(certificate: X509Certificate): String =
        Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(certificate.publicKey.encoded))

    fun spkiSha256(held: HeldCertificate): String = spkiSha256(held.certificate)

    /** Base64 DER, as `ca_certificates` holds them. */
    fun base64Der(certificate: X509Certificate): String = Base64.getEncoder().encodeToString(certificate.encoded)

    /**
     * Whether [chain] (leaf first) validates up to one of [anchors] at [at].
     * Real PKIX validation, no revocation: the simulated supplicant uses it to
     * decide whether a RADIUS server satisfies a profile's pinned CA.
     */
    fun chainsTo(chain: List<X509Certificate>, anchors: List<X509Certificate>, at: Instant): Boolean {
        if (chain.isEmpty() || anchors.isEmpty()) return false
        return runCatching {
            val path = CertificateFactory.getInstance("X.509").generateCertPath(chain)
            val params = PKIXParameters(anchors.map { TrustAnchor(it, null) }.toSet()).apply {
                isRevocationEnabled = false
                date = Date.from(at)
            }
            CertPathValidator.getInstance("PKIX").validate(path, params)
        }.isSuccess
    }
}
