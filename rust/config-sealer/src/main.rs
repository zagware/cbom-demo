//! Seals device configuration bundles before they are pushed to the fleet.
//!
//! The bundle is encrypted with XChaCha20-Poly1305 under a key derived from the
//! fleet operator's passphrase (Argon2id), and the manifest that lists bundle
//! versions is authenticated with HMAC-SHA-512 so devices reject rollbacks.

use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha2::Sha512;

fn bundle_key(passphrase: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase, salt, &mut key)
        .expect("argon2 parameters are static");
    key
}

fn seal(key: &[u8; 32], nonce: &[u8; 24], bundle: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(XNonce::from_slice(nonce), bundle)
        .expect("encryption of an in-memory buffer cannot fail")
}

fn manifest_tag(key: &[u8], manifest: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(manifest);
    mac.finalize().into_bytes().to_vec()
}

fn main() {
    let passphrase = std::env::var("FLEET_PASSPHRASE").expect("FLEET_PASSPHRASE is set by the release job");
    let key = bundle_key(passphrase.as_bytes(), b"fleet-2026-salt");
    let sealed = seal(&key, &[0u8; 24], b"{\"ntp\":\"pool.ntp.org\"}");
    let tag = manifest_tag(&key, &sealed);
    println!("{} bytes sealed, tag {} bytes", sealed.len(), tag.len());
}
