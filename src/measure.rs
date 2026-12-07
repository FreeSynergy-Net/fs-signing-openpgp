//! Pattern: Factory method – the SHA-256 of bytes as the contract's `Digest`, measured in one place.

use std::fmt::Write;

use fs_kernel_signing::{Digest, DigestError};
use sha2::{Digest as _, Sha256};

/// The SHA-256 of `bytes`.
///
/// # Errors
/// [`DigestError`] when the contract does not take the text (not expected).
pub fn digest_of(bytes: &[u8]) -> Result<Digest, DigestError> {
    let hex = Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        });
    Digest::parse(&hex)
}
