//! Pattern: Specification – "is this file not older than what we accepted, and still valid?", as `SourceTrust::check` words it.

use fs_kernel_catalogs::{Claims, TrustRefusal};
use fs_kernel_signing::Digest;

/// What was accepted last: the file must not be below it.
#[derive(Debug, Clone, Copy)]
pub struct Floor<'a> {
    /// Its serial.
    pub serial: u64,
    /// Its SHA-256, where one was kept.
    pub digest: Option<&'a Digest>,
}

/// Serial against `floor`, then expiry against `now` (Unix seconds). Trust objects use it as their claims check;
/// a read flow applies it again as a floor, so an object that forgets it cannot let an old file through.
///
/// # Errors
/// [`TrustRefusal::Rollback`], [`TrustRefusal::Forked`] or [`TrustRefusal::Expired`].
pub fn freshness(
    claims: Claims,
    digest: &Digest,
    floor: Option<Floor<'_>>,
    now: u64,
) -> Result<(), TrustRefusal> {
    if let Some(old) = floor {
        if claims.serial < old.serial {
            return Err(TrustRefusal::Rollback {
                seen: old.serial,
                got: claims.serial,
            });
        }
        if claims.serial == old.serial && old.digest.is_some_and(|d| d != digest) {
            return Err(TrustRefusal::Forked {
                serial: claims.serial,
            });
        }
    }
    if claims.expires.is_some_and(|end| end <= now) {
        return Err(TrustRefusal::Expired);
    }
    Ok(())
}
