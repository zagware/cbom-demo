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

Try interactive suppression on any failing PR by commenting
`/zagware suppress <id> <reason>`, using an id from the comment's "📋 Suppress findings" section.
The workflow commits the suppression to the PR branch and re-scans.
