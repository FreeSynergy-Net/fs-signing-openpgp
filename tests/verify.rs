//! The verifier `openpgp-detached`: only a file with the named hash and a trusted signature becomes `Verified`.

use std::path::Path;

use fs_kernel_registry::{Keyed, Registry};
use fs_kernel_signing::{
    CheckedName, Digest, Fingerprint, Purpose, Verifier, VerifyError, VerifyRequest,
};
use fs_signing_openpgp::testkeys as keys;
use fs_signing_openpgp::{KeyError, MAX_SIGNATURE_BYTES, OpenPgpDetached, TrustedKeys};

// `payload` and `payload!`, hashes made with sha256sum.
const PAYLOAD: &str = "239f59ed55e737c77147cf55ad0c1b030b6d7ee748a7426952f9b852d5a935e5";
const CHANGED: &str = "37ed86b7d5bfaec270d0b91c334b528f054f0447eb35da5bf68bec60d952eed3";

fn check(
    verifier: &OpenPgpDetached,
    file: &Path,
    digest: &str,
    signature: Option<&[u8]>,
) -> Result<Fingerprint, VerifyError> {
    let digest = Digest::parse(digest).unwrap();
    let purpose = Purpose::parse("package").unwrap();
    let mut request = VerifyRequest::new(file, &digest, &purpose);
    if let Some(signature) = signature {
        request = request.with_signature(signature);
    }
    verifier.verify(&request).map(|v| {
        assert_eq!(v.digest(), &digest);
        assert_eq!(v.kind(), "openpgp-detached");
        assert_eq!(
            v.purpose(),
            &purpose,
            "the proof carries the purpose of the request"
        );
        v.fingerprint().clone()
    })
}

fn file(dir: &Path, bytes: &[u8]) -> std::path::PathBuf {
    let path = dir.join("release");
    std::fs::write(&path, bytes).unwrap();
    path
}

fn trusting(key: &pgp::composed::SignedSecretKey) -> OpenPgpDetached {
    OpenPgpDetached::new(TrustedKeys::only(&[&keys::public(key)]).unwrap())
}

#[test]
fn a_trusted_signature_over_the_named_hash_is_verified() {
    let dir = tempfile::tempdir().unwrap();
    let key = keys::key("release");
    let signature = keys::sign(&key, b"payload", &["package"]);
    let path = file(dir.path(), b"payload");
    let fingerprint = check(&trusting(&key), &path, PAYLOAD, Some(&signature)).unwrap();
    assert_eq!(fingerprint.as_str().len(), 64);
}

#[test]
fn wrong_key_tampered_bytes_and_bad_signatures_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (key, other) = (keys::key("release"), keys::key("other"));
    let verifier = trusting(&key);
    let good = keys::sign(&key, b"payload", &["package"]);
    let path = file(dir.path(), b"payload");
    let refused = |digest, signature| check(&verifier, &path, digest, signature).unwrap_err();

    let wrong = keys::sign(&other, b"payload", &["package"]);
    assert!(matches!(
        refused(PAYLOAD, Some(&wrong[..])),
        VerifyError::UnknownKey(_)
    ));
    assert_eq!(refused(PAYLOAD, None), VerifyError::Missing);
    let oversize = vec![b'a'; MAX_SIGNATURE_BYTES + 1];
    for bad in [
        &good[..0],
        &good[..good.len() / 3],
        &good[..good.len() / 2],
        b"not a signature",
        &oversize,
    ] {
        assert_eq!(refused(PAYLOAD, Some(bad)), VerifyError::Invalid);
    }
    // another hash than the file has: refused before the signature is looked at
    assert_eq!(
        refused(CHANGED, Some(&good[..])),
        VerifyError::DigestMismatch
    );
    assert_eq!(refused(CHANGED, None), VerifyError::DigestMismatch);
    // the file was changed after signing
    std::fs::write(&path, b"payload!").unwrap();
    assert_eq!(
        refused(PAYLOAD, Some(&good[..])),
        VerifyError::DigestMismatch
    );
    // and even a description that follows the change does not help
    std::fs::write(&path, b"payload").unwrap();
    let of_other_bytes = keys::sign(&key, b"payload!", &["package"]);
    assert_eq!(
        refused(PAYLOAD, Some(&of_other_bytes[..])),
        VerifyError::Invalid
    );
}

#[test]
fn the_built_in_set_does_not_trust_a_test_key_unless_it_is_added() {
    let dir = tempfile::tempdir().unwrap();
    let key = keys::key("mine");
    let signature = keys::sign(&key, b"payload", &["package"]);
    let path = file(dir.path(), b"payload");
    let builtin = OpenPgpDetached::new(TrustedKeys::builtin());
    assert!(check(&builtin, &path, PAYLOAD, Some(&signature)).is_err());
    let added = OpenPgpDetached::new(TrustedKeys::builtin_and(&keys::public(&key)).unwrap());
    assert!(check(&added, &path, PAYLOAD, Some(&signature)).is_ok());
    let none = TrustedKeys::only(&[]).unwrap();
    assert!(none.is_empty());
    let none = OpenPgpDetached::new(none);
    assert!(check(&none, &path, PAYLOAD, Some(&signature)).is_err());
    assert_eq!(
        TrustedKeys::only(&["no key"]).unwrap_err(),
        KeyError::Unreadable
    );
    assert!(TrustedKeys::builtin_and("no key").is_err());
}

#[test]
fn links_directories_absent_and_oversize_files_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let key = keys::key("release");
    let signature = keys::sign(&key, b"payload", &["package"]);
    let path = file(dir.path(), b"payload");
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut bad_paths = vec![dir.path().to_path_buf(), dir.path().join("absent")];
    // A symlink needs no privilege on unix only; the Windows runner skips this one case.
    #[cfg(unix)]
    {
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        bad_paths.push(link);
    }
    for bad in &bad_paths {
        let r = check(&trusting(&key), bad, PAYLOAD, Some(&signature));
        assert!(matches!(r, Err(VerifyError::Failed(_))), "{r:?}");
    }
    let small = trusting(&key).with_max_bytes(6);
    let r = check(&small, &path, PAYLOAD, Some(&signature));
    assert!(matches!(r, Err(VerifyError::Failed(_))), "{r:?}");
    let exact = trusting(&key).with_max_bytes(7);
    assert!(check(&exact, &path, PAYLOAD, Some(&signature)).is_ok());
}

#[test]
fn there_is_no_verifier_under_the_key_none() {
    let mut registry: Registry<dyn Verifier> = Registry::new();
    registry
        .register(Box::new(OpenPgpDetached::new(TrustedKeys::builtin())))
        .unwrap();
    assert!(registry.get("none").is_none());
    assert_eq!(
        registry.get("openpgp-detached").map(Keyed::key),
        Some("openpgp-detached")
    );
}

#[test]
fn a_signature_counts_only_for_the_one_purpose_it_names() {
    let dir = tempfile::tempdir().unwrap();
    let key = keys::key("release");
    let path = file(dir.path(), b"payload");
    let verifier = trusting(&key);
    let purpose = |name: &str| Purpose::parse(name).unwrap();
    let signed = |purposes: &[&str]| keys::sign(&key, b"payload", purposes);

    assert!(check(&verifier, &path, PAYLOAD, Some(&signed(&["package"]))).is_ok());
    assert_eq!(
        check(&verifier, &path, PAYLOAD, Some(&signed(&["catalog"]))).unwrap_err(),
        VerifyError::WrongPurpose {
            expected: purpose("package"),
            found: Some(purpose("catalog")),
        }
    );
    assert_eq!(
        check(&verifier, &path, PAYLOAD, Some(&signed(&[]))).unwrap_err(),
        VerifyError::WrongPurpose {
            expected: purpose("package"),
            found: None,
        }
    );
    assert_eq!(
        check(
            &verifier,
            &path,
            PAYLOAD,
            Some(&signed(&["catalog", "package"]))
        )
        .unwrap_err(),
        VerifyError::SeveralPurposes {
            expected: purpose("package"),
            first: purpose("catalog"),
        }
    );
}

#[test]
fn the_signature_is_judged_at_the_time_of_the_request() {
    let dir = tempfile::tempdir().unwrap();
    let key = keys::key("release");
    let path = file(dir.path(), b"payload");
    let signature = keys::sign(&key, b"payload", &["package"]);
    let (digest, purpose) = (
        Digest::parse(PAYLOAD).unwrap(),
        Purpose::parse("package").unwrap(),
    );
    // Two days before it was made, a signature made now is from the future.
    let two_days_ago = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 2 * 86_400;
    let request = VerifyRequest::new(&path, &digest, &purpose)
        .with_signature(&signature)
        .at(two_days_ago);
    assert!(matches!(
        trusting(&key).verify(&request),
        Err(VerifyError::Failed(_))
    ));
}
