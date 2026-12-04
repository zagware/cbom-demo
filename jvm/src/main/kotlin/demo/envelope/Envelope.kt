package demo.envelope

import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator

/** Envelope encryption: AES-256-GCM data keys wrapped with RSA-OAEP. */
object Envelope {
    fun wrapCipher(): Cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")

    fun dataCipher(): Cipher = Cipher.getInstance("AES/GCM/NoPadding")

    fun dataKeys(): KeyGenerator = KeyGenerator.getInstance("AES").apply { init(256) }

    fun signingKeys(): KeyPairGenerator =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp384r1")) }
}
