//! The computation, as plain functions over bytes.
use alloc::vec::Vec;
use hmac::{Hmac, Mac};
use sha2::Digest;

/// SHA-256 (FIPS 180-4).
pub fn sha256(data: &[u8]) -> Vec<u8> {
    sha2::Sha256::digest(data).to_vec()
}

/// SHA-512 (FIPS 180-4).
pub fn sha512(data: &[u8]) -> Vec<u8> {
    sha2::Sha512::digest(data).to_vec()
}

/// HMAC-SHA-1 (RFC 2104; vectors RFC 2202). TOTP (RFC 6238) uses it.
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// HMAC-SHA-256 (RFC 2104; vectors RFC 4231).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// Ed25519 verification (RFC 8032), strict: a 32-byte public key, a 64-byte signature.
/// Malformed input is a failed verification, never a panic.
pub fn ed25519_verify(public: &[u8], signature: &[u8], message: &[u8]) -> bool {
    let (Ok(public), Ok(signature)) = (
        <[u8; 32]>::try_from(public),
        <[u8; 64]>::try_from(signature),
    ) else {
        return false;
    };
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&public) else {
        return false;
    };
    key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature))
        .is_ok()
}

/// ECDSA P-256 with SHA-256 verification (FIPS 186-4): a SEC1 public key (65 bytes
/// uncompressed, or 33 compressed) and a 64-byte r||s signature. Malformed input is a
/// failed verification.
pub fn p256_verify(public: &[u8], signature: &[u8], message: &[u8]) -> bool {
    use p256::ecdsa::signature::Verifier;
    let Ok(key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(public) else {
        return false;
    };
    let Ok(sig) = p256::ecdsa::Signature::from_slice(signature) else {
        return false;
    };
    key.verify(message, &sig).is_ok()
}

/// The largest scrypt this library computes (the rule of experiment 0059). Parameters come
/// from stored hash lines, so a bad line, or any caller, must not be able to ask for
/// gigabytes and take the actor's memory.
pub const SCRYPT_MAX_LOG_N: u8 = 17;
pub const SCRYPT_MAX_P: u32 = 16;
pub const SCRYPT_MAX_LEN: usize = 64;
pub const SCRYPT_MAX_MEMORY: u64 = 256 * 1024 * 1024;

/// scrypt (RFC 7914): `log_n` is log2(N). None for a zero length, for parameters over the
/// bounds above (log_n > 17, p > 16, len > 64, or 128·r·N·p over 256 MiB), or for ones
/// scrypt itself refuses.
pub fn scrypt(
    password: &[u8],
    salt: &[u8],
    log_n: u8,
    r: u32,
    p: u32,
    len: usize,
) -> Option<Vec<u8>> {
    if len == 0 || len > SCRYPT_MAX_LEN || log_n > SCRYPT_MAX_LOG_N || p > SCRYPT_MAX_P {
        return None;
    }
    // log_n <= 17 and p <= 16 here, so only r can make this large: 2^7 * 2^32 * 2^17 * 2^4
    // fits in a u64.
    let memory = 128 * u64::from(r) * (1u64 << log_n) * u64::from(p);
    if memory > SCRYPT_MAX_MEMORY {
        return None;
    }
    let params = scrypt::Params::new(log_n, r, p, len).ok()?;
    let mut out = alloc::vec![0u8; len];
    scrypt::scrypt(password, salt, &params, &mut out).ok()?;
    Some(out)
}
