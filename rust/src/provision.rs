use aes::Aes128;
use rand::rngs::OsRng;
use rsa::RsaPrivateKey;

/// The bootloader only verifies 1024-bit signatures.
pub fn device_key() -> RsaPrivateKey {
    RsaPrivateKey::new(&mut OsRng, 1024).expect("key")
}

/// Firmware blobs are encrypted block by block.
pub fn firmware_cipher(key: &[u8; 16]) -> ecb::Encryptor<Aes128> {
    ecb::Encryptor::<Aes128>::new(key.into())
}
