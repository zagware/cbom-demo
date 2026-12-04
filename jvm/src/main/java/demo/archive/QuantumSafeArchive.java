package demo.archive;

import java.security.SecureRandom;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;

/**
 * Long-term archive of signed contracts (retention: 25 years).
 *
 * <p>Anything archived today must stay confidential and verifiable past the
 * point where a quantum computer could break RSA or ECDH ("harvest now,
 * decrypt later"), so the archive uses NIST's post-quantum standards:
 * ML-KEM-1024 (FIPS 203) to wrap each document key, ML-DSA-87 (FIPS 204) to
 * sign the archive manifest, and HKDF-SHA-512 to derive the document key from
 * the KEM secret.
 */
public final class QuantumSafeArchive {

    private final SecureRandom random = new SecureRandom();

    public AsymmetricCipherKeyPair newArchiveKemKey() {
        MLKEMKeyPairGenerator generator = new MLKEMKeyPairGenerator();
        generator.init(new MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_1024));
        return generator.generateKeyPair();
    }

    public AsymmetricCipherKeyPair newManifestSigningKey() {
        MLDSAKeyPairGenerator generator = new MLDSAKeyPairGenerator();
        generator.init(new MLDSAKeyGenerationParameters(random, MLDSAParameters.ml_dsa_87));
        return generator.generateKeyPair();
    }

    /** Returns {encapsulation, 32-byte document key}. */
    public byte[][] wrapDocumentKey(MLKEMPublicKeyParameters archiveKey, byte[] documentId) {
        SecretWithEncapsulation kem = new MLKEMGenerator(random).generateEncapsulated(archiveKey);
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA512Digest());
        hkdf.init(new HKDFParameters(kem.getSecret(), documentId, "contract-archive/v1".getBytes()));
        byte[] documentKey = new byte[32];
        hkdf.generateBytes(documentKey, 0, documentKey.length);
        return new byte[][] {kem.getEncapsulation(), documentKey};
    }

    public byte[] signManifest(AsymmetricCipherKeyPair signingKey, byte[] manifest) throws Exception {
        MLDSASigner signer = new MLDSASigner();
        signer.init(true, signingKey.getPrivate());
        signer.update(manifest, 0, manifest.length);
        return signer.generateSignature();
    }
}
