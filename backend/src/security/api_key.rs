use sha2::{Digest, Sha256};
use uuid::Uuid;

pub fn generate_api_key() -> (String, String, String) {
    let raw = format!("sl_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let prefix = raw.chars().take(12).collect::<String>();
    let hash = hash_secret(&raw);
    (raw, prefix, hash)
}

pub fn hash_secret(value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    hex::encode(hasher.finalize())
}
