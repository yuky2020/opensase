package eu.opensase.android.core

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Needs a device or an emulator: ./gradlew :app:connectedDebugAndroidTest
 *
 * Gradle uninstalls the OpenSASE app, with its data, from every connected device. Use an emulator
 * without an enrolled app, and select it with ANDROID_SERIAL.
 */
@RunWith(AndroidJUnit4::class)
class DeviceKeyStoreTest {
    private val keys = DeviceKeyStore(requireHardware = false)

    @After
    fun cleanUp() = keys.delete(NAME)

    private fun chain(der: ByteArray) =
        CertificateFactory.getInstance("X.509").generateCertificates(ByteArrayInputStream(der)).map { it as X509Certificate }

    private fun valid(cert: X509Certificate, message: ByteArray, signature: ByteArray) =
        Signature.getInstance("SHA256withECDSA").run {
            initVerify(cert)
            update(message)
            verify(signature)
        }

    @Test
    fun signsWithTheKeyOfTheCertificate() {
        val leaf = chain(keys.create(NAME, ByteArray(0))).first()
        assertEquals("EC", leaf.publicKey.algorithm)
        val message = "hello".toByteArray()
        val signature = keys.sign(NAME, MessageDigest.getInstance("SHA-256").digest(message))
        assertTrue(valid(leaf, message, signature))
        assertFalse(valid(leaf, "other".toByteArray(), signature))
    }

    @Test
    fun createReplacesTheKey() {
        val first = chain(keys.create(NAME, ByteArray(0))).first()
        val second = chain(keys.create(NAME, ByteArray(0))).first()
        assertNotEquals(first.publicKey, second.publicKey)
        val message = "hello".toByteArray()
        assertTrue(valid(second, message, keys.sign(NAME, MessageDigest.getInstance("SHA-256").digest(message))))
    }

    @Test
    fun challengeGivesAnAttestation() {
        val certs = chain(keys.create(NAME, "challenge".toByteArray()))
        assertNotNull(certs.first().getExtensionValue(ATTESTATION_OID))
        assertTrue(certs.size > 1)
    }

    @Test
    fun deletedKeyDoesNotSign() {
        keys.create(NAME, ByteArray(0))
        keys.delete(NAME)
        keys.delete(NAME) // no error
        assertThrows(IllegalStateException::class.java) { keys.sign(NAME, ByteArray(32)) }
    }

    /** In hardware, or an error and no key: never a silent software key. */
    @Test
    fun requiresHardware() {
        val strict = DeviceKeyStore()
        val created = runCatching { strict.create(NAME, ByteArray(0)) }
        Log.i("DeviceKeyStoreTest", "hardware key: ${created.exceptionOrNull() ?: "yes"}")
        if (created.isFailure) {
            assertThrows(IllegalStateException::class.java) { strict.sign(NAME, ByteArray(32)) }
        }
    }

    private companion object {
        const val NAME = "test"
        const val ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"
    }
}
