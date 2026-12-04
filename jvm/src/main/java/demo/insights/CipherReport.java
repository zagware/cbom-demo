package demo.insights;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Weekly "Cipher Insights" report for the regional sales team.
 *
 * <p>Cipher Insights is the analytics product; {@link Cipher} below is its
 * anonymised-customer formatter, not javax.crypto.Cipher. Other words that look
 * like cryptography are business vocabulary: DES is the Des Moines site code,
 * RC4 is revenue centre 4, RSA is the ISO 3166 code for South Africa, and the
 * warehouse's md5Checksum column is computed by the vendor's loader (we only
 * copy it through). The legacy export spec says the file is "encrypted with
 * Base64"; it is encoded, which is all the partner needs.
 *
 * <p>The genuinely cryptographic code is the report signature (HMAC-SHA-512),
 * the content digest (SHA-512), the download-key derivation (PBKDF2 with
 * HMAC-SHA-512) and the SecureRandom report id.
 */
public final class CipherReport {

    /** Anonymised customer id formatter from Cipher Insights (the product). */
    public static final class Cipher {
        private final String prefix;

        private Cipher(String prefix) {
            this.prefix = prefix;
        }

        /** Named after the product's API; returns e.g. "CI-0000002a". */
        public static Cipher getInstance(String prefix) {
            return new Cipher(prefix);
        }

        public String encrypt(long customerNumber) {
            return prefix + String.format("%08x", customerNumber);
        }
    }

    // https://exports.example-dw.test/v2/sha1/latest is the vendor's endpoint name.
    static final String EXPORT_URL = "https://exports.example-dw.test/v2/sha1/latest/manifest.json";
    static final Map<String, String> SITES = Map.of("DES", "Des Moines, IA", "RC4", "Revenue centre 4");
    static final String RSA = "RSA"; // ISO 3166-1 alpha-3: South Africa

    private final Cipher anonymiser = Cipher.getInstance("CI-");
    private final SecureRandom random = new SecureRandom();

    public record Row(long customer, String siteCode, String regionIso3, String md5Checksum, long rc4Amount) {}

    public String headline(List<Row> rows) {
        long desMoines = rows.stream().filter(r -> r.siteCode().equals("DES")).count();
        long southAfrica = rows.stream().filter(r -> r.regionIso3().equals(RSA)).count();
        // The old report used "MD5 of the row" for dedupe; the vendor column replaces it.
        return "Des Moines rows: " + desMoines + ", South Africa rows: " + southAfrica;
    }

    public String anonymise(Row row) {
        return anonymiser.encrypt(row.customer());
    }

    /** The vendor's "encryption" (their word): plain Base64. */
    public String vendorEncrypt(String csv) {
        return Base64.getEncoder().encodeToString(csv.getBytes(StandardCharsets.UTF_8));
    }

    public byte[] contentDigest(byte[] report) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-512").digest(report);
    }

    public byte[] sign(byte[] report, byte[] key) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA512");
        mac.init(new SecretKeySpec(key, "HmacSHA512"));
        return mac.doFinal(report);
    }

    public byte[] downloadKey(char[] passphrase, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(passphrase, salt, 600_000, 256);
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(spec).getEncoded();
    }

    public String reportId() {
        byte[] id = new byte[16];
        random.nextBytes(id);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(id);
    }
}
