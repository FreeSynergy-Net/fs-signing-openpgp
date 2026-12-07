//! Pattern: Table test – every refusal of the library stays a refusal and keeps its reason.

use super::*;

fn refused(fingerprint: Option<&str>, reason: Refusal) -> Why {
    Why::from(SignatureOutcome::Refused {
        fingerprint: fingerprint.map(str::to_owned),
        reason,
    })
}

#[test]
fn a_key_that_may_not_be_used_is_named_with_the_reason() {
    for reason in [
        Refusal::Revoked,
        Refusal::KeyExpired,
        Refusal::NotASigningKey,
    ] {
        let text = format!("AB: signature refused: {reason:?}");
        assert_eq!(refused(Some("AB"), reason), Why::Key(text));
        assert!(matches!(refused(None, reason), Why::Check(_)));
    }
}

#[test]
fn a_broken_rule_of_the_signature_is_a_failed_check_with_the_reason() {
    for reason in [
        Refusal::SignatureExpired,
        Refusal::WeakAlgorithm,
        Refusal::WrongSignatureType,
        Refusal::BadTime,
    ] {
        let text = format!("signature refused: {reason:?}");
        assert_eq!(refused(Some("AB"), reason), Why::Check(text.clone()));
        assert_eq!(refused(None, reason), Why::Check(text));
    }
}

#[test]
fn both_contracts_say_the_same() {
    let key = || Why::Key("k".to_owned());
    let check = || Why::Check("c".to_owned());
    assert_eq!(VerifyError::from(Why::Missing), VerifyError::Missing);
    assert_eq!(TrustRefusal::from(Why::Missing), TrustRefusal::Unsigned);
    assert_eq!(VerifyError::from(Why::Invalid), VerifyError::Invalid);
    assert_eq!(TrustRefusal::from(Why::Invalid), TrustRefusal::Invalid);
    assert_eq!(
        VerifyError::from(key()),
        VerifyError::UnknownKey("k".into())
    );
    assert_eq!(
        TrustRefusal::from(key()),
        TrustRefusal::UnknownKey("k".into())
    );
    assert_eq!(VerifyError::from(check()), VerifyError::Failed("c".into()));
    assert_eq!(
        TrustRefusal::from(check()),
        TrustRefusal::Failed("c".into())
    );
}
