# granite-crypto

Cryptographic computation for Granite and Wisp: the audited RustCrypto and dalek crates
(sha2, sha1, hmac, ed25519-dalek, p256, scrypt; base64 and serde_json for VAPID's token), built as a Pack component that a
Granite module (the Wisp interpreter) is composed with by Pack's `compose`. Calls cross by
the Graph ABI. Decided in doc/wisp-packages (experiment 0305), after a spike: through the
composition, an ed25519 verify costs ~173 us, and a 500-byte sha256 ~11 us.

**Computation only:** no host calls and no secrets. Keys, randomness, signing with held keys,
sealing and opening live in Theater's key handler, because Theater records every host call
(randomness included) on the actor's chain.

## What it exports (`granite:crypto/core`)

| Function | What | Vectors |
|---|---|---|
| `sha256(data)`, `sha512(data)` | FIPS 180-4 | FIPS 180-4 "abc", "", the 448-bit message |
| `hmac-sha1(key, data)` | RFC 2104 (TOTP) | RFC 2202 |
| `hmac-sha256(key, data)` | RFC 2104 | RFC 4231 (incl. the large key) |
| `ed25519-verify(public, signature, message)` | RFC 8032, strict | RFC 8032 7.1 tests 1-3, plus changed signature and message |
| `p256-verify(public, signature, message)` | ECDSA P-256 SHA-256, r‖s | RFC 6979 A.2.5 "sample" |
| `scrypt(password, salt, log-n, r, p, len)` | RFC 7914 | RFC 7914 vectors 1 and 2 |
| `scrypt-line(password, salt)` | a stored line, `scrypt$N$r$p$salt-hex$hash-hex` (auth-helper's format and parameters: 2^15, 8, 1, 32 bytes); none for a salt under 16 bytes | round trip |
| `scrypt-check-line(password, line)` | false for a wrong password, or a malformed, costly or short-salted line; constant-time compare | lines, short salts, 16 malformed lines |
| `vapid-signing-input(audience, subject, exp)` | RFC 8292: the ES256 JWT's signing input, claims aud/exp/sub as escaped JSON; the key handler's `p256-sign` signs it | an independent encoding; hostile aud/sub decode back exactly |
| `vapid-header(signing-input, signature, public)` | `vapid t=<jwt>, k=<public key>` | assembly |

Bytes in and out (`list<u8>`). Malformed keys or signatures are a failed verification,
never a trap. scrypt refuses log-n over 17, p over 16, len over 64, and 128·r·N·p over
256 MiB, so a bad stored hash line can't take the actor's memory.

## The rule: link it in, never call it through the host

hmac takes TOTP secrets and scrypt takes passwords. Theater records every host call, its
arguments and its result, on the actor's chain. So this component is only ever **composed
into** the module that uses it (Pack's `compose`), where its functions are internal calls
that nothing records. It is never run as a separate actor or a handler behind a host call.
The build that composes it checks this: the composite has no import named
`granite:crypto/*`.

## Build and test

    nix build .#checks.x86_64-linux.default   # the vectors, on the host (or: cargo test)
    nix build                                  # the component: result/granite_crypto.wasm

The nix build is byte-reproducible (`nix build --rebuild` checks it). A release is a tag
`vX.Y.Z` pushed by colinrozzi: release.yml tests and builds it with a read-only token and
publishes `granite_crypto.wasm` and its sha256. Releases are immutable. Anyone can check one:
`nix build github:colinrozzi/granite-crypto/vX.Y.Z` gives the same bytes.

`src/algo.rs` is the plain functions; `src/guest.rs` (wasm32 only) exports them with
packr-guest.
