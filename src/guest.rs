//! The Pack component: [`crate::algo`] exported as `granite:crypto/core.*`, bytes in and
//! out, for a Granite module to import.
use alloc::string::String;
use alloc::vec::Vec;
use packr_guest::{export, pack_types};

use crate::algo;

packr_guest::setup_guest!();

pack_types! {
    exports {
        granite:crypto/core.sha256: func(data: list<u8>) -> list<u8>,
        granite:crypto/core.sha512: func(data: list<u8>) -> list<u8>,
        granite:crypto/core.hmac-sha1: func(key: list<u8>, data: list<u8>) -> list<u8>,
        granite:crypto/core.hmac-sha256: func(key: list<u8>, data: list<u8>) -> list<u8>,
        granite:crypto/core.ed25519-verify: func(public: list<u8>, signature: list<u8>, message: list<u8>) -> bool,
        granite:crypto/core.p256-verify: func(public: list<u8>, signature: list<u8>, message: list<u8>) -> bool,
        granite:crypto/core.scrypt: func(password: list<u8>, salt: list<u8>, log-n: u8, r: u32, p: u32, len: u32) -> option<list<u8>>,
        granite:crypto/core.scrypt-line: func(password: list<u8>, salt: list<u8>) -> option<string>,
        granite:crypto/core.scrypt-check-line: func(password: list<u8>, line: string) -> bool,
        granite:crypto/core.vapid-signing-input: func(audience: string, subject: string, exp: u64) -> string,
        granite:crypto/core.vapid-header: func(signing-input: string, signature: list<u8>, public: string) -> string,
    }
}

#[export(name = "granite:crypto/core.sha256")]
fn sha256(data: Vec<u8>) -> Vec<u8> {
    algo::sha256(&data)
}

#[export(name = "granite:crypto/core.sha512")]
fn sha512(data: Vec<u8>) -> Vec<u8> {
    algo::sha512(&data)
}

#[export(name = "granite:crypto/core.hmac-sha1")]
fn hmac_sha1(key: Vec<u8>, data: Vec<u8>) -> Vec<u8> {
    algo::hmac_sha1(&key, &data)
}

#[export(name = "granite:crypto/core.hmac-sha256")]
fn hmac_sha256(key: Vec<u8>, data: Vec<u8>) -> Vec<u8> {
    algo::hmac_sha256(&key, &data)
}

#[export(name = "granite:crypto/core.ed25519-verify")]
fn ed25519_verify(public: Vec<u8>, signature: Vec<u8>, message: Vec<u8>) -> bool {
    algo::ed25519_verify(&public, &signature, &message)
}

#[export(name = "granite:crypto/core.p256-verify")]
fn p256_verify(public: Vec<u8>, signature: Vec<u8>, message: Vec<u8>) -> bool {
    algo::p256_verify(&public, &signature, &message)
}

#[export(name = "granite:crypto/core.scrypt")]
fn scrypt(
    password: Vec<u8>,
    salt: Vec<u8>,
    log_n: u8,
    r: u32,
    p: u32,
    len: u32,
) -> Option<Vec<u8>> {
    algo::scrypt(&password, &salt, log_n, r, p, len as usize)
}

#[export(name = "granite:crypto/core.scrypt-line")]
fn scrypt_line(password: Vec<u8>, salt: Vec<u8>) -> Option<String> {
    algo::scrypt_line(&password, &salt)
}

#[export(name = "granite:crypto/core.scrypt-check-line")]
fn scrypt_check_line(password: Vec<u8>, line: String) -> bool {
    algo::scrypt_check_line(&password, &line)
}

#[export(name = "granite:crypto/core.vapid-signing-input")]
fn vapid_signing_input(audience: String, subject: String, exp: u64) -> String {
    algo::vapid_signing_input(&audience, &subject, exp)
}

#[export(name = "granite:crypto/core.vapid-header")]
fn vapid_header(signing_input: String, signature: Vec<u8>, public: String) -> String {
    algo::vapid_header(&signing_input, &signature, &public)
}
