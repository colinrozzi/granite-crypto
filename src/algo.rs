//! The computation, as plain functions over bytes.
use alloc::string::String;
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

/// The parameters a new stored line gets (auth-helper's): N = 2^15, r = 8, p = 1, a 32-byte
/// hash.
const LINE_LOG_N: u8 = 15;
const LINE_R: u32 = 8;
const LINE_P: u32 = 1;

/// The shortest salt a stored line may have: auth-helper's 16 bytes. A shorter one would
/// make a weak line.
pub const LINE_MIN_SALT: usize = 16;

/// A stored password line as auth-helper writes it, `scrypt$N$r$p$salt-hex$hash-hex`, with
/// auth-helper's parameters. The salt is the caller's (16 random bytes, from the host); None
/// for one shorter than [`LINE_MIN_SALT`].
pub fn scrypt_line(password: &[u8], salt: &[u8]) -> Option<String> {
    if salt.len() < LINE_MIN_SALT {
        return None;
    }
    let hash = scrypt(password, salt, LINE_LOG_N, LINE_R, LINE_P, 32)?;
    Some(alloc::format!(
        "scrypt${}${LINE_R}${LINE_P}${}${}",
        1u32 << LINE_LOG_N,
        hex(salt),
        hex(&hash)
    ))
}

/// Whether `password` matches a stored line. False for a wrong password and for a line that
/// is malformed or over [`scrypt`]'s bounds: N a power of two from 2, r and p from 1, a salt
/// of at least [`LINE_MIN_SALT`] bytes, a hash of 16 to 64 bytes. Every byte of the hash is compared (constant time).
pub fn scrypt_check_line(password: &[u8], line: &str) -> bool {
    let parts: Vec<&str> = line.trim().split('$').collect();
    let ["scrypt", n, r, p, salt, want] = parts.as_slice() else {
        return false;
    };
    let (Ok(n), Ok(r), Ok(p), Some(salt), Some(want)) = (
        n.parse::<u64>(),
        r.parse::<u32>(),
        p.parse::<u32>(),
        unhex(salt),
        unhex(want),
    ) else {
        return false;
    };
    if !n.is_power_of_two()
        || n < 2
        || r == 0
        || p == 0
        || salt.len() < LINE_MIN_SALT
        || !(16..=64).contains(&want.len())
    {
        return false;
    }
    let Ok(log_n) = u8::try_from(n.trailing_zeros()) else {
        return false;
    };
    let Some(got) = scrypt(password, &salt, log_n, r, p, want.len()) else {
        return false;
    };
    got.iter().zip(&want).fold(0, |diff, (a, b)| diff | (a ^ b)) == 0
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| [DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 15)]])
        .map(char::from)
        .collect()
}

/// Hex of either case, an even number of digits.
fn unhex(text: &str) -> Option<Vec<u8>> {
    let digits = text.as_bytes();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    digits
        .chunks(2)
        .map(|pair| {
            let high = char::from(pair[0]).to_digit(16)?;
            let low = char::from(pair[1]).to_digit(16)?;
            Some((high * 16 + low) as u8)
        })
        .collect()
}

/// base64url without padding, as JWTs and Web Push write it.
fn base64url(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// VAPID (RFC 8292): the JWT's signing input, `base64url(header).base64url(claims)`, for an
/// ES256 token whose claims are `aud`, `exp` (seconds since 1970) and `sub`. The claims are
/// JSON with the strings escaped (aud comes from a subscription's endpoint), in serde_json's
/// form, keys in order: what the daemon's vapid-header wrote. The key handler signs it
/// (p256-sign); [`vapid_header`] puts the parts together.
pub fn vapid_signing_input(audience: &str, subject: &str, exp: u64) -> String {
    let claims = serde_json::json!({ "aud": audience, "exp": exp, "sub": subject });
    alloc::format!(
        "{}.{}",
        base64url(br#"{"typ":"JWT","alg":"ES256"}"#),
        base64url(&serde_json::to_vec(&claims).expect("a JSON value serializes"))
    )
}

/// The VAPID Authorization value, `vapid t=<jwt>, k=<public key>`: the signing input, the
/// 64-byte r || s signature (base64url), and the P-256 public key as the key handler gives it
/// (base64url, uncompressed).
pub fn vapid_header(signing_input: &str, signature: &[u8], public: &str) -> String {
    alloc::format!(
        "vapid t={signing_input}.{}, k={public}",
        base64url(signature)
    )
}
