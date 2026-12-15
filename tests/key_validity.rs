//! A trusted key with an expired or a revoked signing subkey: both objects refuse and say which rule did.

use std::time::{SystemTime, UNIX_EPOCH};

use fs_kernel_catalogs::{
    Claims, Fetched, FileName, Memory, ProofFault, Proofs, Source, SourceId, SourceTrust,
    TrustRefusal,
};
use fs_kernel_signing::{CheckedName, Digest, Purpose, Verifier, VerifyError, VerifyRequest};
use fs_signing_openpgp::{OpenPgpCatalog, OpenPgpDetached, TrustedKeys, testkeys};
use pgp::composed::{KeyType, SecretKeyParamsBuilder, SignedSecretKey, SubkeyParamsBuilder};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{KeyFlags, SignatureConfig, SignatureType, Subpacket, SubpacketData};
use pgp::types::{Duration, KeyDetails, KeyVersion, Password, Timestamp};

const DATA: &[u8] = b"payload";
const DAY: u32 = 86_400;

fn now() -> u32 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    u32::try_from(since.as_secs()).unwrap()
}

/// A key ten days old with one signing subkey.
fn key_with_subkey() -> SignedSecretKey {
    let created = Timestamp::from_secs(now() - 10 * DAY);
    SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::Ed25519)
        .can_certify(true)
        .can_sign(true)
        .created_at(created)
        .primary_user_id("<release@test>".into())
        .subkeys(vec![
            SubkeyParamsBuilder::default()
                .version(KeyVersion::V6)
                .key_type(KeyType::Ed25519)
                .can_sign(true)
                .created_at(created)
                .build()
                .unwrap(),
        ])
        .build()
        .unwrap()
        .generate(rand::thread_rng())
        .unwrap()
}

/// A signature of the primary key over its subkey: a new binding, or a revocation.
fn over_subkey(
    key: &SignedSecretKey,
    typ: SignatureType,
    more: Vec<SubpacketData>,
) -> pgp::packet::Signature {
    let primary = key.primary_key.public_key().clone();
    let sub = key.secret_subkeys[0].key.public_key().clone();
    let mut config = SignatureConfig::v6(
        rand::thread_rng(),
        typ,
        key.primary_key.algorithm(),
        HashAlgorithm::Sha512,
    )
    .unwrap();
    config.hashed_subpackets = [
        SubpacketData::SignatureCreationTime(Timestamp::from_secs(now() - DAY)),
        SubpacketData::IssuerFingerprint(primary.fingerprint()),
    ]
    .into_iter()
    .chain(more)
    .map(|data| Subpacket::regular(data).unwrap())
    .collect();
    config
        .sign_subkey_binding(&key.primary_key, &primary, &Password::empty(), &sub)
        .unwrap()
}

fn sign_with_subkey(key: &SignedSecretKey, purpose: &str) -> Vec<u8> {
    testkeys::sign_with(&key.secret_subkeys[0].key, DATA, &[purpose])
}

#[derive(Debug)]
struct Beside(Vec<u8>);
impl Proofs for Beside {
    fn proof(&self, _: &FileName, _: usize) -> Result<Option<Vec<u8>>, ProofFault> {
        Ok(Some(self.0.clone()))
    }
}

/// What both objects answer for a signature of the subkey of `key`, which is trusted.
fn ask(key: &SignedSecretKey) -> (Option<VerifyError>, Option<TrustRefusal>) {
    let keys = || TrustedKeys::only(&[&testkeys::public(key)]).unwrap();
    let package = sign_with_subkey(key, "package");
    let signature = sign_with_subkey(key, "catalog");

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("release");
    std::fs::write(&file, DATA).unwrap();
    let digest = Digest::of(DATA);
    let purpose = Purpose::parse("package").unwrap();
    let request = VerifyRequest::new(&file, &digest, &purpose).with_signature(&package);
    let detached = OpenPgpDetached::new(keys()).verify(&request).err();

    let source = Source {
        id: SourceId("test".to_owned()),
        url: "https://example.org/catalog".to_owned(),
        enabled: true,
        reference: false,
    };
    let name = FileName::parse("catalog.xml").unwrap();
    let proofs = Beside(signature.clone());
    let claims = Claims {
        serial: 1,
        expires: Some(u64::from(now()) + 3600),
    };
    let fetched = Fetched::new(
        &source,
        &name,
        DATA,
        claims,
        u64::from(now()),
        Memory::FirstContact,
    )
    .with_proofs(&proofs);
    let catalog = OpenPgpCatalog::new(keys()).check(&fetched).err();
    (detached, catalog)
}

fn assert_refused(key: &SignedSecretKey, reason: &str) {
    let (detached, catalog) = ask(key);
    assert!(
        matches!(&detached, Some(VerifyError::UnknownKey(_))),
        "{detached:?}"
    );
    assert!(
        matches!(&catalog, Some(TrustRefusal::UnknownKey(t)) if t.ends_with(reason)),
        "{catalog:?}"
    );
}

#[test]
fn a_good_signing_subkey_is_accepted() {
    assert_eq!(ask(&key_with_subkey()), (None, None));
}

#[test]
fn an_expired_subkey_is_refused() {
    let mut key = key_with_subkey();
    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    let back = key.secret_subkeys[0].signatures[0]
        .embedded_signature()
        .unwrap()
        .clone();
    key.secret_subkeys[0].signatures = vec![over_subkey(
        &key,
        SignatureType::SubkeyBinding,
        vec![
            SubpacketData::KeyFlags(flags),
            SubpacketData::KeyExpirationTime(Duration::from_secs(DAY)),
            SubpacketData::EmbeddedSignature(Box::new(back)),
        ],
    )];
    assert_refused(&key, "KeyExpired");
}

#[test]
fn a_revoked_subkey_is_refused() {
    let mut key = key_with_subkey();
    let revocation = over_subkey(&key, SignatureType::SubkeyRevocation, Vec::new());
    key.secret_subkeys[0].signatures.push(revocation);
    assert_refused(&key, "Revoked");
}
