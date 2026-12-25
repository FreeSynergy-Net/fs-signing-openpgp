//! Pattern: Strategy – the `Verifier` object `openpgp-detached`: hash first, then the signature, both over the same bytes.

use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fs_kernel_registry::Keyed;
use fs_kernel_signing::{
    Digest, Fingerprint, SignatureKind, Verified, Verifier, VerifyError, VerifyRequest,
};

use crate::TrustedKeys;
use crate::purpose::Named;
use crate::reason::Why;

/// The largest release file checked when nothing else is set (the download limit of today's installer).
pub const MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;

/// Checks a file against its detached `OpenPGP` signature.
#[derive(Debug)]
pub struct OpenPgpDetached {
    keys: TrustedKeys,
    max_bytes: u64,
}

impl OpenPgpDetached {
    /// A verifier that trusts `keys`.
    #[must_use]
    pub fn new(keys: TrustedKeys) -> Self {
        Self {
            keys,
            max_bytes: MAX_ARTIFACT_BYTES,
        }
    }

    /// With another size limit.
    #[must_use]
    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// The whole of a regular file (never through a link), refused when over the limit.
    fn load(&self, path: &Path) -> Result<Vec<u8>, VerifyError> {
        let failed =
            |why: &dyn std::fmt::Display| VerifyError::Failed(format!("{}: {why}", path.display()));
        if !fs::symlink_metadata(path)
            .map_err(|e| failed(&e))?
            .is_file()
        {
            return Err(failed(&"not a regular file"));
        }
        let mut bytes = Vec::new();
        fs::File::open(path)
            .map_err(|e| failed(&e))?
            .take(self.max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| failed(&e))?;
        if u64::try_from(bytes.len()).map_or(true, |n| n > self.max_bytes) {
            return Err(failed(&"larger than allowed"));
        }
        Ok(bytes)
    }
}

impl Keyed for OpenPgpDetached {
    fn key(&self) -> &'static str {
        SignatureKind::OPENPGP_DETACHED
    }
}

impl Verifier for OpenPgpDetached {
    fn verify(&self, request: &VerifyRequest<'_>) -> Result<Verified, VerifyError> {
        let bytes = self.load(request.artifact)?;
        let digest = Digest::of(&bytes);
        if &digest != request.digest {
            return Err(VerifyError::DigestMismatch);
        }
        // The request's clock judges the signature; the system clock only when the caller has none.
        let now = request.now.map_or_else(SystemTime::now, |seconds| {
            UNIX_EPOCH + Duration::from_secs(seconds)
        });
        let fingerprint = self
            .keys
            .signer_at(&bytes, request.signature, now)
            .map_err(Why::from)?;
        // Hash, then signature (key, time), then what the signature is for.
        if let Some(signature) = request.signature {
            Named::of(signature)?.must_be(request.purpose)?;
        }
        let fingerprint = Fingerprint::parse(&fingerprint).map_err(|e| {
            VerifyError::Failed(format!("the key has no usable fingerprint: {}", e.0))
        })?;
        Verified::by(self, request.purpose, digest, fingerprint)
            .ok_or_else(|| VerifyError::Failed("no proof for this kind".to_owned()))
    }
}
