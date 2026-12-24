package eu.opensase.android.core

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Device keys in the security hardware of the phone (ADR-0067), for the Go core. The keys can
 * only sign, cannot be exported and work while the screen is locked, because the tunnel renews
 * its session at any time.
 *
 * [requireHardware] is false only in tests, where the emulator has no such hardware.
 */
class DeviceKeyStore(private val requireHardware: Boolean = true) {
    private val store: KeyStore by lazy { KeyStore.getInstance(PROVIDER).apply { load(null) } }

    /**
     * Creates an ECDSA P-256 key in place of an earlier one with this name. Returns its
     * certificate chain, the leaf first, as concatenated DER. A [challenge] that is not empty
     * makes the chain an attestation of the key. Throws if the phone would keep the key in
     * software: the core then uses its own key file.
     */
    fun create(name: String, challenge: ByteArray): ByteArray {
        val spec = KeyGenParameterSpec.Builder(alias(name), KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_NONE) // the core sends the digest
        if (challenge.isNotEmpty()) spec.setAttestationChallenge(challenge)
        val key = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
            .apply { initialize(spec.build()) }
            .generateKeyPair().private
        if (requireHardware && !inHardware(key)) {
            delete(name)
            throw IllegalStateException("this device keeps keys in software")
        }
        return store.getCertificateChain(alias(name)).fold(ByteArray(0)) { der, cert -> der + cert.encoded }
    }

    /** Signs a SHA-256 [digest]; the result is an ASN.1 ECDSA signature. */
    fun sign(name: String, digest: ByteArray): ByteArray {
        val key = store.getKey(alias(name), null) as? PrivateKey
            ?: throw IllegalStateException("the device key is missing")
        return Signature.getInstance("NONEwithECDSA").run {
            initSign(key)
            update(digest)
            sign()
        }
    }

    /** Deletes a key; it is not an error if there is none. */
    fun delete(name: String) = store.deleteEntry(alias(name))

    private fun inHardware(key: PrivateKey): Boolean {
        val info = KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            @Suppress("DEPRECATION")
            return info.isInsideSecureHardware
        }
        return when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
            KeyProperties.SECURITY_LEVEL_STRONGBOX,
            KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE,
            -> true
            else -> false
        }
    }

    private fun alias(name: String) = "opensase.$name"

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
    }
}
