//! Pattern: Adapter – what the library found instead of a trusted signature, as the two contracts can say it. The ONE
//! place that reads the library's outcome. Its types may grow: everything unknown here is a refusal.

use fs_kernel_catalogs::TrustRefusal;
use fs_kernel_signing::VerifyError;
use fs_lib_signature::{Refusal, SignatureOutcome};

/// Why a file is not believed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Why {
    Missing,
    Invalid,
    /// The key is not to be used: not trusted, revoked, expired or not for signing.
    Key(String),
    /// The signature breaks another rule, or the library said something this crate does not know.
    Check(String),
}

impl From<SignatureOutcome> for Why {
    fn from(outcome: SignatureOutcome) -> Self {
        match outcome {
            SignatureOutcome::Missing => Self::Missing,
            SignatureOutcome::Invalid => Self::Invalid,
            SignatureOutcome::UnknownKey { issuer } => Self::Key(issuer),
            // As an error: a good signature of a key the rule does not trust.
            SignatureOutcome::Valid { fingerprint } => Self::Key(fingerprint),
            SignatureOutcome::Refused {
                fingerprint,
                reason,
            } => refused(fingerprint, reason),
            _ => Self::Check("signature refused: unknown answer of the check".to_owned()),
        }
    }
}

fn refused(fingerprint: Option<String>, reason: Refusal) -> Why {
    let text = format!("signature refused: {reason:?}");
    match (reason, fingerprint) {
        (Refusal::Revoked | Refusal::KeyExpired | Refusal::NotASigningKey, Some(key)) => {
            Why::Key(format!("{key}: {text}"))
        }
        _ => Why::Check(text),
    }
}

impl From<Why> for VerifyError {
    fn from(why: Why) -> Self {
        match why {
            Why::Missing => Self::Missing,
            Why::Invalid => Self::Invalid,
            Why::Key(text) => Self::UnknownKey(text),
            Why::Check(text) => Self::Failed(text),
        }
    }
}

impl From<Why> for TrustRefusal {
    fn from(why: Why) -> Self {
        match why {
            Why::Missing => Self::Unsigned,
            Why::Invalid => Self::Invalid,
            Why::Key(text) => Self::UnknownKey(text),
            Why::Check(text) => Self::Failed(text),
        }
    }
}

#[cfg(test)]
mod tests;
