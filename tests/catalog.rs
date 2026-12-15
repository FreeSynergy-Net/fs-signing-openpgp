//! The trust object `openpgp-catalog` with generated test keys.

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use fs_kernel_catalogs::{
    Claims, Fetched, FileName, Memory, ProofFault, Proofs, Seen, Source, SourceId, SourceTrust,
    TrustRefusal, Vouched,
};
use fs_kernel_signing::Digest;
use fs_signing_openpgp::testkeys as keys;
use fs_signing_openpgp::{OPENPGP_CATALOG, OpenPgpCatalog, TrustedKeys};
use pgp::composed::SignedSecretKey;

// The file `5|100|a`; its hash is fixed text made with sha256sum.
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

/// The moment the file says it ends: an hour after the tests began, so that signatures made now are valid before it.
fn end() -> u64 {
    static END: OnceLock<u64> = OnceLock::new();
    *END.get_or_init(|| today() + 3600)
}

fn today() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn claims() -> Claims {
    Claims {
        serial: 5,
        expires: Some(end()),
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
    let memory = seen.map_or(Memory::FirstContact, Memory::from);
    let fetched = Fetched::new(&source, &name, file, claims(), now, memory).with_proofs(&files);
    trust.check(&fetched)
}

#[test]
fn a_signed_and_fresh_file_is_vouched_for_with_its_measured_hash() {
    let key = keys::key("catalog");
    let trust = OpenPgpCatalog::new(trusted(&key));
    let proof = keys::sign(&key, FIVE, &["catalog"]);
    let vouched = ask(&trust, FIVE, Some(&proof), None, end() - 1).unwrap();
    assert_eq!(vouched.by_key(), OPENPGP_CATALOG);
    assert_eq!(vouched.seen().serial, 5);
    assert_eq!(vouched.seen().digest.as_str(), FIVE_HASH);
    // the same file comes again
    assert!(ask(&trust, FIVE, Some(&proof), Some(vouched.seen()), end() - 1).is_ok());
}

#[test]
fn wrong_key_tampered_truncated_and_missing_signatures_are_refused() {
    let (key, other) = (keys::key("catalog"), keys::key("other"));
    let trust = OpenPgpCatalog::new(trusted(&key));
    let good = keys::sign(&key, FIVE, &["catalog"]);
    let refused =
        |file: &[u8], proof: Option<&[u8]>| ask(&trust, file, proof, None, end() - 60).unwrap_err();
    assert_eq!(refused(FIVE, None), TrustRefusal::Unsigned);
    assert!(matches!(
        refused(FIVE, Some(&keys::sign(&other, FIVE, &["catalog"]))),
        TrustRefusal::UnknownKey(_)
    ));
    assert_eq!(refused(b"5|100|b", Some(&good)), TrustRefusal::Invalid);
    for bad in [&good[..0], &good[..good.len() / 3], &good[..good.len() / 2]] {
        assert_eq!(refused(FIVE, Some(bad)), TrustRefusal::Invalid);
    }
    let builtin = OpenPgpCatalog::new(TrustedKeys::builtin());
    assert!(matches!(
        ask(&builtin, FIVE, Some(&good), None, end() - 60),
        Err(TrustRefusal::UnknownKey(_))
    ));
    let empty = OpenPgpCatalog::new(TrustedKeys::only(&[]).unwrap());
    assert_eq!(
        ask(&empty, FIVE, Some(&good), None, end() - 60).unwrap_err(),
        TrustRefusal::NoRoot
    );
}

#[test]
fn a_signature_that_cannot_be_had_is_a_fault_and_not_unsigned() {
    let trust = OpenPgpCatalog::new(trusted(&keys::key("catalog")));
    let huge = vec![b'x'; 64 * 1024 + 1];
    let r = ask(&trust, FIVE, Some(&huge), None, end() - 60);
    assert!(matches!(r, Err(TrustRefusal::Failed(_))), "{r:?}");
}

#[test]
fn a_good_signature_does_not_save_an_expired_old_or_forked_file() {
    let key = keys::key("catalog");
    let trust = OpenPgpCatalog::new(trusted(&key));
    let proof = keys::sign(&key, FIVE, &["catalog"]);
    let seen = |serial, hash: &str| Seen {
        serial,
        digest: Digest::parse(hash).unwrap(),
    };
    for now in [end(), end() + 1] {
        assert_eq!(
            ask(&trust, FIVE, Some(&proof), None, now).unwrap_err(),
            TrustRefusal::Expired
        );
    }
    assert_eq!(
        ask(
            &trust,
            FIVE,
            Some(&proof),
            Some(&seen(6, FIVE_HASH)),
            end() - 60
        )
        .unwrap_err(),
        TrustRefusal::Rollback { seen: 6, got: 5 }
    );
    let another = "0".repeat(64);
    assert_eq!(
        ask(
            &trust,
            FIVE,
            Some(&proof),
            Some(&seen(5, &another)),
            end() - 60
        )
        .unwrap_err(),
        TrustRefusal::Forked { serial: 5 }
    );
}

#[test]
fn the_signature_is_judged_at_the_callers_time_and_not_at_the_system_clock() {
    let key = keys::key("catalog");
    let trust = OpenPgpCatalog::new(trusted(&key));
    let proof = keys::sign(&key, FIVE, &["catalog"]);
    // Seen from two days ago, a signature made today is from the future.
    let before = today() - 2 * 86_400;
    let r = ask(&trust, FIVE, Some(&proof), None, before);
    assert!(
        matches!(&r, Err(TrustRefusal::Failed(t)) if t.ends_with("BadTime")),
        "{r:?}"
    );
    let r = ask(&trust, FIVE, Some(&proof), None, u64::MAX);
    assert!(matches!(r, Err(TrustRefusal::Failed(_))), "{r:?}");
}

#[test]
fn a_signature_made_for_another_purpose_or_for_none_or_for_several_is_no_catalog_signature() {
    let key = keys::key("catalog");
    let trust = OpenPgpCatalog::new(trusted(&key));
    for purposes in [
        &["package"][..],
        &[][..],
        &["catalog", "package"][..],
        &["catalog", "catalog"][..],
    ] {
        let proof = keys::sign(&key, FIVE, purposes);
        let r = ask(&trust, FIVE, Some(&proof), None, end() - 60);
        assert!(
            matches!(r, Err(TrustRefusal::Failed(_))),
            "{purposes:?}: {r:?}"
        );
    }
}
