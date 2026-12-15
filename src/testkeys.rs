//! Pattern: Factory – test keys made here and thrown away; no real private key is used or stored.
//! Only with the feature `testkeys`.
#![allow(clippy::missing_panics_doc)] // test support: a failure to make a key ends the test

use fs_kernel_signing::PURPOSE_NOTATION;
/// The key type these helpers hand around.
pub use pgp::composed::SignedSecretKey;
use pgp::composed::{
    ArmorOptions, DetachedSignature, KeyType, SecretKeyParamsBuilder, SubpacketConfig,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{Notation, Subpacket, SubpacketData};
use pgp::types::{KeyVersion, Password, SigningKey, Timestamp};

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

/// An armored detached signature over `data` made by the primary key, for exactly the `purposes` named (none: a
/// signature from before purposes existed; several: one that is valid for all of them, which a verifier refuses).
#[must_use]
pub fn sign(key: &SignedSecretKey, data: &[u8], purposes: &[&str]) -> Vec<u8> {
    sign_with(&key.primary_key, data, purposes)
}

/// As [`sign`], made by any signing key (a subkey, for instance).
#[must_use]
pub fn sign_with(signer: &impl SigningKey, data: &[u8], purposes: &[&str]) -> Vec<u8> {
    // The purpose is a HASHED, NON-critical notation (RFC 9580 section 5.2.3.24).
    let mut hashed = vec![
        Subpacket::regular(SubpacketData::IssuerFingerprint(signer.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
    ];
    hashed.extend(purposes.iter().map(|purpose| {
        Subpacket::regular(SubpacketData::Notation(Notation {
            readable: true,
            name: PURPOSE_NOTATION.as_bytes().to_vec().into(),
            value: purpose.as_bytes().to_vec().into(),
        }))
        .unwrap()
    }));
    DetachedSignature::sign_binary_data_with_subpackets(
        rand::thread_rng(),
        signer,
        &Password::empty(),
        HashAlgorithm::Sha512,
        data,
        SubpacketConfig::UserDefined {
            hashed,
            unhashed: Vec::new(),
        },
    )
    .unwrap()
    .to_armored_bytes(ArmorOptions::default())
    .unwrap()
}
