use hmac::{Hmac, Mac};
use sha1::Sha1;
use uuid::Uuid;

type HmacSha1 = Hmac<Sha1>;

const BASE32_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn encode_base32(bytes: &[u8]) -> String {
    let mut output = String::new();
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            let index = ((buffer >> (bits - 5)) & 31) as usize;
            output.push(BASE32_ALPHABET[index] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        let index = ((buffer << (5 - bits)) & 31) as usize;
        output.push(BASE32_ALPHABET[index] as char);
    }
    output
}

pub fn decode_base32(value: &str) -> Option<Vec<u8>> {
    let mut buffer: u32 = 0;
    let mut bits = 0;
    let mut output = Vec::new();
    for ch in value.chars().filter(|c| *c != '=' && !c.is_whitespace()) {
        let upper = ch.to_ascii_uppercase();
        let index = BASE32_ALPHABET
            .iter()
            .position(|candidate| *candidate as char == upper)? as u32;
        buffer = (buffer << 5) | index;
        bits += 5;
        if bits >= 8 {
            output.push(((buffer >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
    }
    Some(output)
}

pub fn generate_secret() -> String {
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let mut bytes = Vec::with_capacity(20);
    bytes.extend_from_slice(a.as_bytes());
    bytes.extend_from_slice(&b.as_bytes()[..4]);
    encode_base32(&bytes)
}

pub fn totp_at(secret: &str, unix_secs: i64) -> String {
    let key = decode_base32(secret).unwrap_or_default();
    let step = (unix_secs.max(0) / 30) as u64;
    let mut mac = HmacSha1::new_from_slice(&key).expect("hmac key");
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    format!("{:06}", binary % 1_000_000)
}

pub fn verify_totp(secret: &str, code: &str, unix_secs: i64) -> bool {
    let code = code.trim();
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    (-1..=1).any(|offset| totp_at(secret, unix_secs + offset * 30) == code)
}

pub fn otpauth_url(email: &str, secret: &str) -> String {
    let encode = |value: &str| {
        value
            .replace('%', "%25")
            .replace(':', "%3A")
            .replace('@', "%40")
            .replace(' ', "%20")
    };
    format!(
        "otpauth://totp/Sentinel%20Ledger:{}?secret={}&issuer=Sentinel%20Ledger",
        encode(email),
        secret
    )
}

pub fn generate_recovery_codes() -> Vec<String> {
    (0..8)
        .map(|_| {
            let raw = Uuid::new_v4().simple().to_string().to_uppercase();
            format!("{}-{}", &raw[..4], &raw[4..8])
        })
        .collect()
}
