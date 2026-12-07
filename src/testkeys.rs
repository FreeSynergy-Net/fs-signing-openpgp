//! Pattern: Factory – test keys made here and thrown away; no real private key is used or stored.
//! Only with the feature `testkeys`.
#![allow(clippy::missing_panics_doc)] // test support: a failure to make a key ends the test

/// The key type these helpers hand around.
pub use pgp::composed::SignedSecretKey;
use pgp::composed::{ArmorOptions, DetachedSignature, KeyType, SecretKeyParamsBuilder};
use pgp::crypto::hash::HashAlgorithm;
use pgp::types::{KeyVersion, Password};

/// A fresh V6 Ed25519 key that may certify and sign.
#[must_use]
pub fn key(name: &str) -> SignedSecretKey {
    SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::Ed25519)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id(format!("<{name}@test>"))
        .build()
        .unwrap()
        .generate(rand::thread_rng())
        .unwrap()
}

/// Its armored public key.
#[must_use]
pub fn public(key: &SignedSecretKey) -> String {
    key.to_public_key()
        .to_armored_string(ArmorOptions::default())
        .unwrap()
}

/// An armored detached signature over `data`.
#[must_use]
pub fn sign(key: &SignedSecretKey, data: &[u8]) -> Vec<u8> {
    DetachedSignature::sign_binary_data(
        rand::thread_rng(),
        &key.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha512,
        data,
    )
    .unwrap()
    .to_armored_bytes(ArmorOptions::default())
    .unwrap()
}
