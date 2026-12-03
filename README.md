# cbom-demo

End-to-end test bed and demo for the **CBOM (cryptography inventory)** engine in
[zagware-scanner](https://github.com/zagware/zagware-scanner#cryptography-inventory-cbom).

> Everything cryptographic in this repository is **deliberately weak test material**: self-signed
> certificates for `*.demo.zagware.test` and, in one scenario branch, demo private keys, all
> generated for this repo only.

## How it works

[`.github/workflows/zagware-cbom.yml`](.github/workflows/zagware-cbom.yml) builds the scanner image
from a pinned `zagware-scanner` commit (`SCANNER_REF`) and runs it on every pull request with:

| Setting | Value |
|---|---|
| `ZAGWARE_CBOM_ENABLED` | `true` |
| `ZAGWARE_CBOM_FAIL_ON` | `broken`: the check fails on net-new classically broken crypto |

A push to `main` only builds the image, which warms the layer cache the PRs read. To test a newer
scanner build, bump `SCANNER_REF` and push. Every open demo PR re-runs when it is synchronised.

## Baseline (`main`)

| File | Asset | Expected status |
|---|---|---|
| `deploy/tls/api.crt` | RSA-2048 certificate, SHA-256 signature | acceptable · quantum-vulnerable (LOW) |
| `deploy/tls/edge.crt` | ECDSA P-256 certificate | acceptable · quantum-vulnerable (LOW) |
| `config/openssl.cnf` | `MinProtocol = TLSv1.2` | acceptable · quantum unknown (INFO) |
| `app/server.py` | `ssl.TLSVersion.TLSv1_2` (Python detector) | acceptable · quantum unknown (INFO) |
| `app/legacy/partner_export.py` | MD5 link signing and DES-CBC (Python detector) | broken (HIGH), so the refactor, rename and removal scenarios have something to change |

These are present in the base branch, so no PR reports them as new.

## Scenario PRs

Each PR is kept open as a living demo. The **Expected** column is what the scan comment should
show; a mismatch is a regression.

### Certificates and TLS configuration (CBOMkit-theia)

| Scenario | Change | Expected CBOM result | Check |
|---|---|---|---|
| [Legacy partner certificate](https://github.com/zagware/cbom-demo/pull/1) | adds an RSA-1024 / SHA-1 certificate | 1 × HIGH (`RSA-1024`, broken) | ❌ fails |
| [TLS floor lowered](https://github.com/zagware/cbom-demo/pull/2) | `MinProtocol` TLSv1.2 → TLSv1 | 1 × HIGH (`TLS 1.0`, broken) | ❌ fails |
| [SHA-1-signed certificate](https://github.com/zagware/cbom-demo/pull/3) | adds an RSA-2048 certificate signed with SHA-1 | 1 × HIGH (broken by its signature) | ❌ fails |
| [New services, quantum-vulnerable](https://github.com/zagware/cbom-demo/pull/4) | adds RSA-3072 and ECDSA P-384 certificates | 2 × LOW (quantum-vulnerable) | ✅ passes |
| [Evasion attempt](https://github.com/zagware/cbom-demo/pull/5) | adds `.cbomkitignore` containing `**` plus an RSA-1024 certificate | still 1 × HIGH: the scanner removes `.cbomkitignore` from its clone | ❌ fails |
| [Accepted risk (suppressed)](https://github.com/zagware/cbom-demo/pull/6) | adds an RSA-1024 certificate and suppresses its id in `.zagware/suppressions.yaml` | ✅ no new risky crypto | ✅ passes |
| [Docs only](https://github.com/zagware/cbom-demo/pull/7) | README change | ✅ no new risky crypto | ✅ passes |

### Source code and key files (Zagware detectors)

| Scenario | Change | Expected CBOM result | Check |
|---|---|---|---|
| [Python: legacy token auth](https://github.com/zagware/cbom-demo/pull/8) | `hashlib.md5` session ids, and `jwt.decode(..., algorithms=["HS256", "none"])` | 2 × HIGH (`MD5`, `JWT-none`) | ❌ fails |
| [Python: key service](https://github.com/zagware/cbom-demo/pull/9) | RSA-3072 signing key, AES-256-GCM data keys, `secrets` nonces | 1 × LOW (`RSA-3072`), plus 2 inventory-only assets | ✅ passes |
| [Go: payments client](https://github.com/zagware/cbom-demo/pull/10) | `tls.Config{MinVersion: tls.VersionTLS10}`, `des.NewTripleDESCipher`, `rsa.GenerateKey(rand.Reader, 1024)` | 3 × HIGH (`TLS 1.0`, `3DES`, `RSA-1024`) | ❌ fails |
| [Go: post-quantum TLS](https://github.com/zagware/cbom-demo/pull/11) | TLS 1.3 with `CurvePreferences: X25519MLKEM768`, `mlkem.GenerateKey768` | 1 × INFO (`TLS 1.3`), plus ML-KEM and hybrid KEM counted as quantum-resistant | ✅ passes |
| [Deploy SSH key](https://github.com/zagware/cbom-demo/pull/12) | adds an `ssh-rsa` 1024-bit **public** key | 1 × HIGH (`RSA-1024` public key) | ❌ fails |
| [Java: legacy card vault](https://github.com/zagware/cbom-demo/pull/13) | `Cipher.getInstance("AES/ECB/PKCS5Padding")`, `MessageDigest.getInstance("SHA-1")`, RSA `KeyPairGenerator` with `initialize(1024)` | 3 × HIGH (`AES-ECB`, `SHA-1`, `RSA-1024`) | ❌ fails |
| [Kotlin: envelope encryption](https://github.com/zagware/cbom-demo/pull/14) | `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`, `AES/GCM/NoPadding` with `init(256)`, EC `secp384r1` | 2 × LOW (`RSA`, reported without ECB; `ECDSA-P-384`), 1 × INFO (`AES-GCM`: the cipher call does not carry the key size) | ✅ passes |
| [JDK policy re-enables TLS 1.0/1.1](https://github.com/zagware/cbom-demo/pull/15) | `java.security` whose `jdk.tls.disabledAlgorithms` no longer lists `TLSv1`, `TLSv1.1` | 2 × HIGH (`TLS 1.0`, `TLS 1.1` permitted) | ❌ fails |
| [Node: legacy session](https://github.com/zagware/cbom-demo/pull/16) | `createHash('md5')`, `createCipheriv('des-ede3-cbc', …)`, `jwt.verify(…, { algorithms: ['HS256', 'none'] })` | 3 × HIGH (`MD5`, `3DES-CBC`, `JWT-none`) | ❌ fails |
| [TypeScript: WebCrypto keys](https://github.com/zagware/cbom-demo/pull/17) | `subtle.generateKey` for RSA-OAEP 4096 / SHA-384, AES-GCM 256 and ECDSA P-384 | 2 × LOW (`RSA-4096`, `ECDSA-P-384`), plus 2 inventory-only assets | ✅ passes |
| [C#: legacy payment tokens](https://github.com/zagware/cbom-demo/pull/18) | `MD5.Create()`, `Aes.Create()` with `aes.Mode = CipherMode.ECB`, `SslProtocols.Tls11` | 3 × HIGH (`MD5`, `AES-ECB`, `TLS 1.1`) | ❌ fails |
| [Rust: device keys](https://github.com/zagware/cbom-demo/pull/19) | `RsaPrivateKey::new(&mut OsRng, 1024)`, `ecb::Encryptor::<Aes128>` | 2 × HIGH (`RSA-1024`, `AES-128-ECB`) | ❌ fails |
| [C: legacy TLS gateway](https://github.com/zagware/cbom-demo/pull/20) | OpenSSL `EVP_des_ede3_cbc()`, `SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION)` | 2 × HIGH (`3DES-CBC`, `TLS 1.0`) | ❌ fails |
| [PHP: legacy login](https://github.com/zagware/cbom-demo/pull/21) | `md5($password)`, `openssl_encrypt(…, 'des-ede3-cbc', …)` | 2 × HIGH (`MD5`, `3DES-CBC`) | ❌ fails |
| [Ruby: partner API](https://github.com/zagware/cbom-demo/pull/22) | `OpenSSL::PKey::RSA.new(1024)`, `JWT.decode(…, algorithm: 'none')` | 2 × HIGH (`RSA-1024`, `JWT-none`) | ❌ fails |

### Infrastructure, policy and dependencies (Zagware detectors, 3.9.0)

| Scenario | Change | Expected CBOM result | Check |
|---|---|---|---|
| [Terraform: edge load balancer](https://github.com/zagware/cbom-demo/pull/23) | `ssl_policy = "ELBSecurityPolicy-2016-08"`, KMS key `RSA_3072` | 1 × HIGH (`TLS 1.0`: the policy's minimum), 1 × LOW (`RSA-3072`) | ❌ fails |
| [Python: ETag hashing (heuristic)](https://github.com/zagware/cbom-demo/pull/24) | `etag = hashlib.md5(body).hexdigest()`, `hashlib.sha1(body, usedforsecurity=False)` | 2 × INFO, marked "likely non-security use (heuristic)" | ✅ passes |
| [Repo CBOM policy](https://github.com/zagware/cbom-demo/pull/25) | `.zagware/cbom-policy.yaml` with `SHA-1: none` and `RSA: HIGH`, plus a SHA-1 git object id and an RSA-3072 key | 1 × HIGH (`RSA-3072`, "repo policy"); SHA-1 inventory only; the comment states the overrides. Passes: the gate is status-based | ✅ passes |
| [Crypto dependencies](https://github.com/zagware/cbom-demo/pull/26) | `requirements.txt` with `cryptography` and `pycrypto` | ✅ no new risky crypto; "📚 2 cryptography libraries among this PR's dependencies" (inventory only) | ✅ passes |

### End-to-end set (3.9.1)

Each scenario's exact expectation (new findings with file and line, check result, libraries, files
not inspected) is in [`scenarios.json`](scenarios.json).

#### No false positives: crypto-sounding code that is not crypto

| Scenario | What it shows | Expected CBOM result | Check |
|---|---|---|---|
| [Python: warehouse sync (crypto-sounding names, strong crypto only)](https://github.com/zagware/cbom-demo/pull/27) | md5_checksum columns, the Des Moines site code, the RSA region code and a 'Cipher' product class are business vocabulary. The only cryptography is HMAC-SHA-512, scrypt, ChaCha20-Poly1305 and the CSPRNG. | no new risky crypto | ✅ passes |
| [Java: Cipher Insights report (crypto-sounding names, strong crypto only)](https://github.com/zagware/cbom-demo/pull/28) | A domain class called Cipher with getInstance(), DES/RC4/RSA as business codes, a sha1 URL and Base64 'encryption'. Real crypto: SHA-512, HmacSHA512, PBKDF2WithHmacSHA512, SecureRandom. | no new risky crypto | ✅ passes |
| [TypeScript: Cipher Insights export widget and its WebCrypto test double](https://github.com/zagware/cbom-demo/pull/29) | The test double's 'SHA-1' is a fixture-table lookup on a provider object, not a hash. Real crypto: SHA-512, HMAC-SHA-512, randomUUID. | no new risky crypto | ✅ passes |
| [C#: Cipher Insights report (crypto-sounding names, strong crypto only)](https://github.com/zagware/cbom-demo/pull/30) | Insights.Cipher is a domain class; DES/RC4/RSA are business codes. Real crypto: SHA512, HMACSHA512, PBKDF2-SHA512, RandomNumberGenerator. | no new risky crypto | ✅ passes |
| [PHP: Cipher Insights report (crypto-sounding names, strong crypto only)](https://github.com/zagware/cbom-demo/pull/31) | Real crypto: hash('sha512'), hash_hmac('sha512'), Argon2id, random_bytes. | no new risky crypto | ✅ passes |
| [Go: Cipher Insights report (crypto-sounding names, strong crypto only)](https://github.com/zagware/cbom-demo/pull/32) | Real crypto: SHA-512, HMAC-SHA-512, ML-KEM-1024, crypto/rand. | no new risky crypto | ✅ passes |

#### Heuristics, diffing and multi-language PRs

| Scenario | What it shows | Expected CBOM result | Check |
|---|---|---|---|
| [Python: cache LDAP binds; ETags for staff avatars](https://github.com/zagware/cbom-demo/pull/33) | The bind cache is keyed on MD5(username:password) and the avatar ETag on MD5(body). Only the second is a non-security use. | 1 × HIGH (`MD5`); 1 × INFO (`MD5`) | ❌ fails |
| [Refactor the Northwind export for the settlement-service split](https://github.com/zagware/cbom-demo/pull/34) | Typed settings, logging and reordered functions. The cryptography is unchanged, so this PR adds no new crypto even though every line moved. | no new risky crypto | ✅ passes |
| [Move the Northwind export to app/partners/](https://github.com/zagware/cbom-demo/pull/35) | A pure rename: the legacy MD5/DES code is not new, but the CBOM identity includes the file path, so it is reported as new at its new path. | 2 × HIGH (`DES-CBC`, `MD5`) | ❌ fails |
| [Northwind export: drop MD5 link signing and DES (PLAT-2211)](https://github.com/zagware/cbom-demo/pull/36) | Links are signed with HMAC-SHA-512; the CSV is no longer encrypted here. | no new risky crypto | ✅ passes |
| [Checkout v2 across services (Python, Go, Java, TypeScript, Ruby)](https://github.com/zagware/cbom-demo/pull/37) | Receipt codes (SHA-1), card fingerprints (MD5), gift-card vault (3DES), device-bound sessions (ECDSA P-256) and webhook verification (HMAC-SHA-256). | 3 × HIGH (`3DES-CBC`, `MD5`, `SHA-1`); 2 × LOW (`ECDSA-P-256`, `ECDSA`) | ❌ fails |

#### Robustness (3.9.1): files the detectors cannot inspect

| Scenario | What it shows | Expected CBOM result | Check |
|---|---|---|---|
| [Commit the built checkout Lambda bundle](https://github.com/zagware/cbom-demo/pull/38) | The deploy job cannot reach the private npm registry, so the esbuild output (1.2 MB) is committed. It is over the detectors' 1 MiB per-file cap. | no new risky crypto; 🚫 not inspected: `web/checkout-lambda/dist/handler.js` | ✅ passes |
| [Add the TlsConfigParser fuzz crash reproducer (FUZZ-219)](https://github.com/zagware/cbom-demo/pull/39) | 20,000 unclosed setEnabledProtocols( calls after one complete one: the input that used to blow the parser's stack. Kept verbatim as a regression input. | 1 × HIGH (`TLS 1.0`) | ❌ fails |
| [Import the logistics partner's customer drop (Latin-1 file name)](https://github.com/zagware/cbom-demo/pull/40) | The file name is not valid UTF-8; git stores it byte for byte. | 1 × HIGH (`MD5`) | ❌ fails |

#### Suppressions, keys, Keccak and post-quantum

| Scenario | What it shows | Expected CBOM result | Check |
|---|---|---|---|
| [C#: skip supplier photos we already have (CDN Content-MD5)](https://github.com/zagware/cbom-demo/pull/41) | MD5 is fixed by the CDN's object metadata; accepted in SR-351 and suppressed in .zagware/suppressions.yaml. | no new risky crypto | ✅ passes |
| [Dev stack: commit the fake IdP and payments-simulator signing keys](https://github.com/zagware/cbom-demo/pull/42) | DEMO KEYS generated for this repo only. Committing a private key is exactly what this PR demonstrates should be caught. | 2 × LOW (`ECDSA-P-256`, `RSA-2048`) | ❌ fails (Secrets: a private key in a public repository; CBOM alone would pass) |
| [Go: derive Ethereum deposit addresses (Keccak-256)](https://github.com/zagware/cbom-demo/pull/43) | Go: derive Ethereum deposit addresses (Keccak-256) | 1 × INFO (`Keccak-256`) | ✅ passes |
| [Java: post-quantum contract archive (ML-KEM-1024, ML-DSA-87)](https://github.com/zagware/cbom-demo/pull/47) | Bouncy Castle's FIPS 203/204 implementations with HKDF-SHA-512. | no new risky crypto | ✅ passes |
| [Accept unsigned JWTs: internal gateway (C#) and support impersonation (PHP)](https://github.com/zagware/cbom-demo/pull/52) | ValidAlgorithms includes "none"; lcobucci/jwt forUnsecuredSigner(). | 2 × HIGH (`JWT-none`) | ❌ fails |

#### Infrastructure as code

| Scenario | What it shows | Expected CBOM result | Check |
|---|---|---|---|
| [CloudFormation: spring campaign site behind CloudFront](https://github.com/zagware/cbom-demo/pull/44) | ViewerCertificate has no MinimumProtocolVersion, so CloudFront allows TLSv1. | 1 × HIGH (`TLS 1.0`) | ❌ fails |
| [Azure: partner portal App Service and statement-signing key](https://github.com/zagware/cbom-demo/pull/45) | RSA-2048 Key Vault key; the App Service keeps minTlsVersion 1.0 for a partner. | 1 × HIGH (`TLS 1.0`); 1 × LOW (`RSA-2048`) | ❌ fails |
| [GCP: EU storefront SSL policy and Cloud KMS keys](https://github.com/zagware/cbom-demo/pull/46) | RSA_SIGN_PKCS1_2048_SHA256 signing key, default AES-256-GCM encryption key, and an SSL policy without min_tls_version (GCP default TLS 1.0). | 1 × HIGH (`TLS 1.0`); 1 × LOW (`RSA-2048`); 1 × INFO (`SHA-256`) | ❌ fails |

#### Dependency inventory

| Scenario | What it shows | Expected CBOM result | Check |
|---|---|---|---|
| [Wallet web: add signing, password and JWT dependencies](https://github.com/zagware/cbom-demo/pull/48) | @noble/curves, bcryptjs, jsonwebtoken and tweetnacl, with package-lock.json. | no new risky crypto; 📚 6 crypto libraries | ✅ passes |
| [Go: encrypted nightly backups with age](https://github.com/zagware/cbom-demo/pull/49) | go.mod/go.sum bring in filippo.io/age, golang-jwt/jwt/v5 and x/crypto. | no new risky crypto; 📚 4 crypto libraries | ✅ passes |
| [Rust: seal device configuration bundles](https://github.com/zagware/cbom-demo/pull/50) | Cargo.lock brings in RustCrypto argon2, chacha20poly1305, hmac and sha2. | no new risky crypto; 📚 6 crypto libraries | ✅ passes |
| [Java: partner statements service dependencies](https://github.com/zagware/cbom-demo/pull/51) | pom.xml with Bouncy Castle, Nimbus JOSE+JWT and Spring Security Crypto. | no new risky crypto; 📚 3 crypto libraries | ✅ passes |

Try interactive suppression on any failing PR by commenting
`/zagware suppress <id> <reason>`, using an id from the comment's "📋 Suppress findings" section.
The workflow commits the suppression to the PR branch and re-scans.

## Verifying the demo

[`scripts/verify_prs.py`](scripts/verify_prs.py) reads every PR's latest scan comment and check
result with `gh` and compares them with [`scenarios.json`](scenarios.json): the exact set of new
findings (severity, asset, file and line), pass or fail, and the policy, library and
not-inspected notes. It prints one row per PR and exits 1 on any mismatch.

```bash
scripts/verify_prs.py            # every scenario
scripts/verify_prs.py --pr 33    # one PR
```
