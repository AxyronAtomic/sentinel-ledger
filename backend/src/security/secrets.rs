use chacha20poly1305::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    ChaCha20Poly1305,
};
use sha2::{Digest, Sha256};

fn master_key() -> [u8; 32] {
    let material = std::env::var("ENCRYPTION_KEY")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| {
            std::env::var("JWT_SECRET")
                .unwrap_or_else(|_| "dev-only-sentinel-ledger-secret-change-me-32bytes".to_string())
        });
    let digest = Sha256::digest(material.as_bytes());
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

pub fn encrypt_secret(plaintext: &str) -> Result<String, String> {
    let cipher = ChaCha20Poly1305::new((&master_key()).into());
    let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext.as_bytes())
        .map_err(|_| "no se pudo cifrar el secreto".to_string())?;
    let mut combined = nonce.to_vec();
    combined.extend_from_slice(&ciphertext);
    Ok(hex::encode(combined))
}

pub fn decrypt_secret(encoded: &str) -> Result<String, String> {
    let bytes = hex::decode(encoded).map_err(|_| "secreto cifrado inválido".to_string())?;
    if bytes.len() < 12 {
        return Err("secreto cifrado incompleto".to_string());
    }
    let (nonce_bytes, ciphertext) = bytes.split_at(12);
    let cipher = ChaCha20Poly1305::new((&master_key()).into());
    let nonce = chacha20poly1305::Nonce::from_slice(nonce_bytes);
    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| "no se pudo descifrar el secreto".to_string())?;
    String::from_utf8(plaintext).map_err(|_| "secreto descifrado inválido".to_string())
}
