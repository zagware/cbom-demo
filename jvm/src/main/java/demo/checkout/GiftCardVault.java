package demo.checkout;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Gift-card numbers are stored encrypted for the point-of-sale integration.
 * The POS vendor's SDK decrypts them on the till with Triple DES, so the
 * checkout has to match until the vendor ships AES support (ticket POS-77).
 */
public final class GiftCardVault {

    private final SecretKeySpec key;

    public GiftCardVault(byte[] tripleDesKey) {
        this.key = new SecretKeySpec(tripleDesKey, "DESede");
    }

    public byte[] seal(byte[] cardNumber, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
        return cipher.doFinal(cardNumber);
    }
}
