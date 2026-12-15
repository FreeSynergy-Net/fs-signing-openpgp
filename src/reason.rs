//! Pattern: Adapter – what the library found instead of a trusted signature, as the two contracts can say it. The ONE
//! place that reads the library's outcome. Its types may grow: everything unknown here is a refusal.

use fs_kernel_catalogs::TrustRefusal;
use fs_kernel_signing::{Fingerprint, VerifyError};
use fs_lib_signature::{Refusal, SignatureOutcome};

/// Why a file is not believed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Why {
    Missing,
    Invalid,
    /// The key is not to be used: not trusted, revoked, expired or not for signing. The fingerprint is the one the
    /// signature names, when the library knows it; `text` says which rule refused.
    Key {
        fingerprint: Option<String>,
        text: String,
    },
    /// The signature carries its own expiry and it has passed (judged at the caller's time).
    Expired(String),
    /// The signature breaks another rule, or the library said something this crate does not know.
    Check(String),
}

impl From<SignatureOutcome> for Why {
    fn from(outcome: SignatureOutcome) -> Self {
        match outcome {
            SignatureOutcome::Missing => Self::Missing,
            SignatureOutcome::Invalid => Self::Invalid,
            SignatureOutcome::UnknownKey { issuer } => Self::Key {
                text: issuer.clone(),
                fingerprint: Some(issuer),
            },
            // As an error: a good signature of a key the rule does not trust.
            SignatureOutcome::Valid { fingerprint } => Self::Key {
                text: fingerprint.clone(),
                fingerprint: Some(fingerprint),
            },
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
        (Refusal::SignatureExpired, _) => Why::Expired(text),
        (Refusal::Revoked | Refusal::KeyExpired | Refusal::NotASigningKey, Some(key)) => Why::Key {
            text: format!("{key}: {text}"),
            fingerprint: Some(key),
        },
        _ => Why::Check(text),
    }
}

impl From<Why> for VerifyError {
    fn from(why: Why) -> Self {
        match why {
            Why::Missing => Self::Missing,
            Why::Invalid => Self::Invalid,
            // A key id of 16 digits is no fingerprint: it cannot be named in `UnknownKey`, so it is a failed check.
            Why::Key { fingerprint, text } => fingerprint
                .and_then(|f| Fingerprint::parse(&f).ok())
                .map_or_else(|| Self::Failed(text), Self::UnknownKey),
            Why::Expired(_) => Self::Expired,
            Why::Check(text) => Self::Failed(text),
        }
    }
}

impl From<Why> for TrustRefusal {
    fn from(why: Why) -> Self {
        match why {
            Why::Missing => Self::Unsigned,
            Why::Invalid => Self::Invalid,
            Why::Key { text, .. } => Self::UnknownKey(text),
            Why::Expired(text) | Why::Check(text) => Self::Failed(text),
        }
    }
}

#[cfg(test)]
mod tests;
