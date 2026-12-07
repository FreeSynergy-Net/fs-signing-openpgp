//! The trust object `openpgp-catalog` with generated test keys.

use std::collections::BTreeMap;

use fs_kernel_catalogs::{
    Claims, Fetched, FileName, ProofFault, Proofs, Seen, Source, SourceId, SourceTrust,
    TrustRefusal, Vouched,
};
use fs_kernel_signing::Digest;
use fs_signing_openpgp::testkeys as keys;
use fs_signing_openpgp::{OPENPGP_CATALOG, OpenPgpCatalog, TrustedKeys};
use pgp::composed::SignedSecretKey;

// `5|100|a`: serial 5, valid before second 100; hash made with sha256sum.
const FIVE: &[u8] = b"5|100|a";
const FIVE_HASH: &str = "c836c921e5a20b0bd66658b31a07e04bee2164a7c50ee3954a4a9a287eb92d95";

fn trusted(key: &SignedSecretKey) -> TrustedKeys {
    TrustedKeys::only(&[&keys::public(key)]).unwrap()
}

fn reference_source() -> Source {
    Source {
        id: SourceId("test".to_owned()),
        url: "https://example.org/catalog".to_owned(),
        enabled: true,
        reference: false,
    }
}

fn claims() -> Claims {
    Claims {
        serial: 5,
        expires: Some(100),
    }
}

/// The proof files of a fake source, by name.
#[derive(Debug, Clone, Default)]
struct Files(BTreeMap<String, Vec<u8>>);
impl Proofs for Files {
    fn proof(&self, name: &FileName, limit: usize) -> Result<Option<Vec<u8>>, ProofFault> {
        match self.0.get(name.as_str()) {
            Some(bytes) if bytes.len() > limit => Err(ProofFault::TooLarge),
            bytes => Ok(bytes.cloned()),
        }
    }
}

fn catalog() -> FileName {
    FileName::parse("catalog.xml").unwrap()
}

/// A source with this signature beside `catalog.xml`, or with nothing.
fn beside(signature: Option<&[u8]>) -> Files {
    Files(
        signature
            .map(|s| ("catalog.xml.asc".to_owned(), s.to_vec()))
            .into_iter()
            .collect(),
    )
}

fn ask(
    trust: &dyn SourceTrust,
    file: &[u8],
    proof: Option<&[u8]>,
    seen: Option<&Seen>,
    now: u64,
) -> Result<Vouched, TrustRefusal> {
    let source = reference_source();
    let (name, files) = (catalog(), beside(proof));
    let mut fetched = Fetched::new(&source, &name, file, claims(), now).with_proofs(&files);
    if let Some(seen) = seen {
        fetched = fetched.with_seen(seen);
    }
    trust.check(&fetched)
}

#[test]
fn a_signed_and_fresh_file_is_vouched_for_with_its_measured_hash() {
    let key = keys::key("catalog");
    let trust = OpenPgpCatalog::new(trusted(&key));
    let proof = keys::sign(&key, FIVE);
    let vouched = ask(&trust, FIVE, Some(&proof), None, 99).unwrap();
    assert_eq!(vouched.by_key(), OPENPGP_CATALOG);
    assert_eq!(vouched.seen().serial, 5);
    assert_eq!(vouched.seen().digest.as_str(), FIVE_HASH);
    // the same file comes again
    assert!(ask(&trust, FIVE, Some(&proof), Some(vouched.seen()), 99).is_ok());
}

#[test]
fn wrong_key_tampered_truncated_and_missing_signatures_are_refused() {
    let (key, other) = (keys::key("catalog"), keys::key("other"));
    let trust = OpenPgpCatalog::new(trusted(&key));
    let good = keys::sign(&key, FIVE);
    let refused =
        |file: &[u8], proof: Option<&[u8]>| ask(&trust, file, proof, None, 50).unwrap_err();
    assert_eq!(refused(FIVE, None), TrustRefusal::Unsigned);
    assert!(matches!(
        refused(FIVE, Some(&keys::sign(&other, FIVE))),
        TrustRefusal::UnknownKey(_)
    ));
    assert_eq!(refused(b"5|100|b", Some(&good)), TrustRefusal::Invalid);
    for bad in [&good[..0], &good[..good.len() / 3], &good[..good.len() / 2]] {
        assert_eq!(refused(FIVE, Some(bad)), TrustRefusal::Invalid);
    }
    let builtin = OpenPgpCatalog::new(TrustedKeys::builtin());
    assert!(matches!(
        ask(&builtin, FIVE, Some(&good), None, 50),
        Err(TrustRefusal::UnknownKey(_))
    ));
    let empty = OpenPgpCatalog::new(TrustedKeys::only(&[]).unwrap());
    assert_eq!(
        ask(&empty, FIVE, Some(&good), None, 50).unwrap_err(),
        TrustRefusal::NoRoot
    );
}

#[test]
fn a_signature_that_cannot_be_had_is_a_fault_and_not_unsigned() {
    let trust = OpenPgpCatalog::new(trusted(&keys::key("catalog")));
    let huge = vec![b'x'; 64 * 1024 + 1];
    let r = ask(&trust, FIVE, Some(&huge), None, 50);
    assert!(matches!(r, Err(TrustRefusal::Failed(_))), "{r:?}");
}

#[test]
fn a_good_signature_does_not_save_an_expired_old_or_forked_file() {
    let key = keys::key("catalog");
    let trust = OpenPgpCatalog::new(trusted(&key));
    let proof = keys::sign(&key, FIVE);
    let seen = |serial, hash: &str| Seen {
        serial,
        digest: Digest::parse(hash).unwrap(),
    };
    for now in [100, 101] {
        assert_eq!(
            ask(&trust, FIVE, Some(&proof), None, now).unwrap_err(),
            TrustRefusal::Expired
        );
    }
    assert_eq!(
        ask(&trust, FIVE, Some(&proof), Some(&seen(6, FIVE_HASH)), 50).unwrap_err(),
        TrustRefusal::Rollback { seen: 6, got: 5 }
    );
    let another = "0".repeat(64);
    assert_eq!(
        ask(&trust, FIVE, Some(&proof), Some(&seen(5, &another)), 50).unwrap_err(),
        TrustRefusal::Forked { serial: 5 }
    );
}
