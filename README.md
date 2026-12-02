# cbom-demo

End-to-end test bed and demo for the **CBOM (cryptography inventory)** engine in
[zagware-scanner](https://github.com/zagware/zagware-scanner#cryptography-inventory-cbom).

> Everything cryptographic in this repository is **deliberately weak test material**: self-signed
> certificates for `*.demo.zagware.test`, generated for this repo only. No private keys are
> committed.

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

Try interactive suppression on any failing PR by commenting
`/zagware suppress <id> <reason>`, using an id from the comment's "📋 Suppress findings" section.
The workflow commits the suppression to the PR branch and re-scans.
