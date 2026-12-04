# GCP edge for the EU storefront migration: an external HTTPS load balancer's
# SSL policy and the Cloud KMS keys the storefront uses.

resource "google_kms_key_ring" "storefront" {
  name     = "storefront-eu"
  location = "europe-west1"
}

# Signs order confirmations. RSA-2048 matches the key the AWS storefront used,
# so the mobile apps' pinned verification code keeps working.
resource "google_kms_crypto_key" "order_signing" {
  name     = "order-signing"
  key_ring = google_kms_key_ring.storefront.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm = "RSA_SIGN_PKCS1_2048_SHA256"
  }
}

# Encrypts customer addresses at rest (Cloud KMS default: AES-256-GCM).
resource "google_kms_crypto_key" "address_encryption" {
  name            = "address-encryption"
  key_ring        = google_kms_key_ring.storefront.id
  rotation_period = "7776000s"
}

# Copied from the GCP quick-start. No min_tls_version, so GCP's default
# applies: TLS 1.0.
resource "google_compute_ssl_policy" "storefront" {
  name    = "storefront-eu"
  profile = "COMPATIBLE"
}
