//! Cryptographic computation for Granite and Wisp (experiment 0305, doc/wisp-packages):
//! the audited RustCrypto and dalek crates, exposed as a Pack component that a Granite
//! module (the Wisp interpreter) is composed with, calls crossing by the Graph ABI.
//!
//! **Computation only:** hashes, HMAC, signature verification and password hashing.
//! Nothing here holds a key, signs with one, decrypts, or makes randomness. Those live in
//! Theater's key handler, because Theater records every host call's result on the
//! actor's chain, so a secret made or read in wasm would be on record.
//!
//! [`algo`] is the plain functions, tested on the host against the official vectors.
//! On wasm32 the `guest` module exports them as `granite:crypto/core.*`.
#![cfg_attr(target_arch = "wasm32", no_std)]

extern crate alloc;

pub mod algo;

#[cfg(target_arch = "wasm32")]
mod guest;
