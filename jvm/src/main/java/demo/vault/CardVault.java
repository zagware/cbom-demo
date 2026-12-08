package demo.vault;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;

/** Card vault encryption, matching what the legacy HSM bridge accepts. */
public final class CardVault {
    public byte[] seal(SecretKey key, byte[] pan) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(pan);
    }

    public byte[] fingerprint(byte[] pan) throws Exception {
        return MessageDigest.getInstance("SHA-1").digest(pan);
    }

    public KeyPair bridgeKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);
        return kpg.generateKeyPair();
    }
}
