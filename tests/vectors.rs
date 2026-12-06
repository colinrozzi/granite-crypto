//! Every function against its official test vectors.
use granite_crypto::algo::*;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn sha256_fips_180_4() {
    assert_eq!(
        sha256(b"abc"),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        sha256(b""),
        hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert_eq!(
        sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
    );
}

#[test]
fn sha512_fips_180_4() {
    assert_eq!(
        sha512(b"abc"),
        hex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
    );
}

#[test]
fn hmac_sha1_rfc_2202() {
    assert_eq!(
        hmac_sha1(&[0x0b; 20], b"Hi There"),
        hex("b617318655057264e28bc0b6fb378c8ef146be00")
    );
    assert_eq!(
        hmac_sha1(b"Jefe", b"what do ya want for nothing?"),
        hex("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79")
    );
}

#[test]
fn hmac_sha256_rfc_4231() {
    assert_eq!(
        hmac_sha256(&[0x0b; 20], b"Hi There"),
        hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    );
    assert_eq!(
        hmac_sha256(b"Jefe", b"what do ya want for nothing?"),
        hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
    // test case 6: a key larger than the block size
    assert_eq!(
        hmac_sha256(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        ),
        hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
    );
}

#[test]
fn ed25519_verify_rfc_8032() {
    let cases = [
        (
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];
    for (public, message, signature) in cases {
        let (public, message, signature) = (hex(public), hex(message), hex(signature));
        assert!(ed25519_verify(&public, &signature, &message), "{public:?}");
        let mut bad = signature.clone();
        bad[63] ^= 1;
        assert!(
            !ed25519_verify(&public, &bad, &message),
            "a changed signature"
        );
        let mut other = message.clone();
        other.push(0);
        assert!(
            !ed25519_verify(&public, &signature, &other),
            "a changed message"
        );
    }
    // malformed lengths are a failed verification, not a panic
    assert!(!ed25519_verify(&[0; 31], &[0; 64], b""));
    assert!(!ed25519_verify(&[0; 32], &[0; 63], b""));
}

#[test]
fn p256_verify_rfc_6979_a_2_5() {
    // P-256, SHA-256, message "sample"
    let mut public = vec![0x04];
    public.extend(hex(
        "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
    ));
    public.extend(hex(
        "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    ));
    let mut signature = hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716");
    signature.extend(hex(
        "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
    ));
    assert!(p256_verify(&public, &signature, b"sample"));
    assert!(!p256_verify(&public, &signature, b"samplf"));
    assert!(
        !p256_verify(&public[..64], &signature, b"sample"),
        "a malformed key"
    );
}

#[test]
fn scrypt_rfc_7914() {
    assert_eq!(
        scrypt(b"", b"", 4, 1, 1, 64).unwrap(),
        hex("77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906")
    );
    assert_eq!(
        scrypt(b"password", b"NaCl", 10, 8, 16, 64).unwrap(),
        hex("fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640")
    );
    assert!(scrypt(b"x", b"y", 4, 1, 1, 0).is_none(), "a zero length");
}

#[test]
fn scrypt_refuses_what_could_take_the_actors_memory() {
    // each bound refused before any memory is taken (these would take GiBs, or hours)
    assert!(scrypt(b"x", b"y", 18, 1, 1, 32).is_none(), "log_n over 17");
    assert!(scrypt(b"x", b"y", 4, 1, 17, 32).is_none(), "p over 16");
    assert!(scrypt(b"x", b"y", 4, 1, 1, 65).is_none(), "len over 64");
    // 128 * 16 * 2^17 * 2 = 512 MiB
    assert!(
        scrypt(b"x", b"y", 17, 16, 2, 32).is_none(),
        "memory over 256 MiB"
    );
    assert!(
        scrypt(b"x", b"y", 17, u32::MAX, 16, 32).is_none(),
        "no overflow"
    );
    assert!(
        scrypt(b"x", b"y", 255, 1, 1, 32).is_none(),
        "an absurd log_n"
    );
    // the p and len bounds themselves are allowed (a cheap case)
    assert!(
        scrypt(b"x", b"y", 4, 1, 16, 64).is_some(),
        "p 16 and len 64"
    );
}

#[test]
fn scrypt_lines_as_auth_helper_writes_them() {
    // RFC 7914 vector 3 with a 16-byte salt instead of its 14-byte one, so a line can hold it;
    // the hash is the library's own scrypt, which the RFC vectors above pin
    let salt = b"SodiumChloride!!";
    let hash = scrypt(b"pleaseletmein", salt, 14, 8, 1, 64).unwrap();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let line = format!("scrypt$16384$8$1${}${}", hex(salt), hex(&hash));
    assert!(scrypt_check_line(b"pleaseletmein", &line));
    assert!(!scrypt_check_line(b"pleaseletmeim", &line));
    assert!(scrypt_check_line(
        b"pleaseletmein",
        &line.to_uppercase().replace("SCRYPT", "scrypt")
    ));
    assert!(
        scrypt_check_line(b"pleaseletmein", &format!("  {line}\n")),
        "trimmed"
    );

    // a new line checks, with auth-helper's parameters
    let line = scrypt_line(b"hunter2", &[7; 16]).unwrap();
    assert!(
        line.starts_with("scrypt$32768$8$1$07070707070707070707070707070707$"),
        "{line}"
    );
    assert_eq!(line.len(), "scrypt$32768$8$1$".len() + 32 + 1 + 64);
    assert!(scrypt_check_line(b"hunter2", &line));
    assert!(!scrypt_check_line(b"hunter3", &line));
}

#[test]
fn salts_under_16_bytes_make_no_line_and_check_false() {
    assert!(scrypt_line(b"hunter2", &[7; 15]).is_none());
    assert!(scrypt_line(b"hunter2", b"").is_none());
    // RFC 7914 vector 2 as a line: right password, but a 4-byte salt
    let rfc2 = "scrypt$1024$8$16$4e61436c$fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162";
    assert!(!scrypt_check_line(b"password", rfc2));
    let empty = "scrypt$1024$8$1$$fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162";
    assert!(!scrypt_check_line(b"password", empty));
}

#[test]
fn malformed_or_costly_scrypt_lines_are_false() {
    let h = "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162";
    let s = "4e61436c4e61436c4e61436c4e61436c";
    for line in [
        String::new(),
        format!("scrypt$1024$8$16${s}"),
        format!("scrypt$1024$8$16${s}${h}$x"),
        format!("bcrypt$1024$8$16${s}${h}"),
        format!("scrypt$1000$8$16${s}${h}"), // N not a power of two
        format!("scrypt$1$8$16${s}${h}"),    // N below 2
        format!("scrypt$1024$0$16${s}${h}"), // r zero
        format!("scrypt$1024$8$0${s}${h}"),  // p zero
        format!("scrypt$1024$8$17${s}${h}"), // p over 16
        format!("scrypt$262144$8$1${s}${h}"), // N over 2^17
        format!("scrypt$131072$16$2${s}${h}"), // 512 MiB
        format!("scrypt$1024$8$16${s}4${h}"), // odd salt
        format!("scrypt$1024$8$16${s}g4${h}"), // non-hex salt
        format!("scrypt$1024$8$16${s}$fdbabe1c9d3472007856e7190d01e9"), // 15-byte hash
        format!("scrypt$1024$8$16${s}${h}{h}{h}"), // 96-byte hash
        format!("scrypt$-1024$8$16${s}${h}"),
    ] {
        assert!(!scrypt_check_line(b"password", &line), "{line}");
    }
}

#[test]
fn vapid_signing_input_is_the_jwt_the_daemon_wrote() {
    // header and claims as base64url of the JSON (computed independently, with Python)
    assert_eq!(
        vapid_signing_input("https://push.example.net", "mailto:a@b.c", 44200),
        "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.\
         eyJhdWQiOiJodHRwczovL3B1c2guZXhhbXBsZS5uZXQiLCJleHAiOjQ0MjAwLCJzdWIiOiJtYWlsdG86YUBiLmMifQ"
    );
}

#[test]
fn vapid_claims_escape_the_audience_and_subject() {
    use base64::Engine;
    // aud comes from a subscription's endpoint: a quote, a backslash, a newline, a control
    // byte and non-ASCII must decode back exactly, as their own strings, with nothing injected
    let aud = "https://x\",\"exp\":1,\"a\":\"\\\n\u{1}é";
    let sub = "mailto:\"}{";
    let input = vapid_signing_input(aud, sub, 7);
    let claims = input.split('.').nth(1).unwrap();
    let json = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(claims)
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(
        parsed,
        serde_json::json!({ "aud": aud, "exp": 7, "sub": sub })
    );
    assert_eq!(parsed.as_object().unwrap().len(), 3);
}

#[test]
fn vapid_header_puts_the_parts_together() {
    assert_eq!(
        vapid_header("a.b", &[1, 2, 3, 250, 251, 255], "BPUB"),
        "vapid t=a.b.AQID-vv_, k=BPUB"
    );
}
