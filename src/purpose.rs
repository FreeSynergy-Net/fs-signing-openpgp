//! Pattern: Adapter – what a detached signature says it was made FOR: the hashed notation `purpose@freesynergy.net`
//! of the signature, read as the contract `signing` wants it (exactly one, equal to the expected one).
//!
//! Deviation: this is the one place of this crate that reads an `OpenPGP` packet itself; `fs-lib-signature` has no
//! notion of a purpose yet (card in CHECKLIST.md: move it there). It reads, it never decides trust.

use std::io::Cursor;

use fs_kernel_signing::{CheckedName, PURPOSE_NOTATION, Purpose, VerifyError};
use pgp::composed::{Deserializable, DetachedSignature};

/// What the signed (hashed) part of a signature names.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Named {
    /// No purpose: a signature from before purposes existed.
    Nothing,
    /// Exactly one.
    One(Purpose),
    /// Several, which would make the signature valid for all of them; the first, for the message.
    Several(Purpose),
}

impl Named {
    /// Reads the notations of the HASHED area; the unhashed area is never looked at (anyone can write there).
    ///
    /// # Errors
    /// [`VerifyError::Failed`] when the signature cannot be read or a notation is no purpose name.
    pub(crate) fn of(signature: &[u8]) -> Result<Self, VerifyError> {
        let (parsed, _) = DetachedSignature::from_armor_single(Cursor::new(signature))
            .map_err(|_| VerifyError::Invalid)?;
        let mut found = Vec::new();
        for notation in parsed.signature.notations() {
            if notation.name.as_ref() != PURPOSE_NOTATION.as_bytes() {
                continue;
            }
            let purpose = std::str::from_utf8(notation.value.as_ref())
                .ok()
                .and_then(|text| Purpose::parse(text).ok())
                .ok_or_else(|| {
                    VerifyError::Failed("the purpose of the signature is no valid name".to_owned())
                })?;
            found.push(purpose);
        }
        let mut found = found.into_iter();
        Ok(match (found.next(), found.next()) {
            (None, _) => Self::Nothing,
            (Some(one), None) => Self::One(one),
            (Some(first), Some(_)) => Self::Several(first),
        })
    }

    /// Tell, don't ask: does the signature say it is for `expected`, and for nothing else?
    ///
    /// # Errors
    /// [`VerifyError::WrongPurpose`] or [`VerifyError::SeveralPurposes`].
    pub(crate) fn must_be(self, expected: &Purpose) -> Result<(), VerifyError> {
        match self {
            Self::One(found) if &found == expected => Ok(()),
            Self::One(found) => Err(VerifyError::WrongPurpose {
                expected: expected.clone(),
                found: Some(found),
            }),
            Self::Nothing => Err(VerifyError::WrongPurpose {
                expected: expected.clone(),
                found: None,
            }),
            Self::Several(first) => Err(VerifyError::SeveralPurposes {
                expected: expected.clone(),
                first,
            }),
        }
    }
}
