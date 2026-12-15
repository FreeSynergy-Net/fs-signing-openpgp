//! Pattern: Strategy – the `SourceTrust` object `openpgp-catalog`: a detached `OpenPGP` signature over the catalog file.

use std::time::{Duration, UNIX_EPOCH};

use fs_kernel_catalogs::{Fetched, FileName, SourceTrust, TrustRefusal, Vouched, freshness};
use fs_kernel_registry::Keyed;
use fs_kernel_signing::{CheckedName, Digest, Purpose};

use crate::purpose::Named;
use crate::reason::Why;
use crate::{MAX_SIGNATURE_BYTES, TrustedKeys};

/// The key of [`OpenPgpCatalog`]; its proof is the file `<name of the catalog>.asc`.
pub const OPENPGP_CATALOG: &str = "openpgp-catalog";

/// What a catalog signature must be made for (a standard purpose of the contract `signing`).
const CATALOG_PURPOSE: &str = "catalog";

/// Vouches for a catalog file that a trusted key signed and that is neither old, forked nor expired.
#[derive(Debug)]
pub struct OpenPgpCatalog {
    keys: TrustedKeys,
}

impl OpenPgpCatalog {
    /// An object that trusts `keys`.
    #[must_use]
    pub fn new(keys: TrustedKeys) -> Self {
        Self { keys }
    }
}

impl Keyed for OpenPgpCatalog {
    fn key(&self) -> &'static str {
        OPENPGP_CATALOG
    }
}

impl SourceTrust for OpenPgpCatalog {
    fn check(&self, fetched: &Fetched<'_>) -> Result<Vouched, TrustRefusal> {
        if self.keys.is_empty() {
            return Err(TrustRefusal::NoRoot);
        }
        let name = FileName::parse(&format!("{}.asc", fetched.name))
            .map_err(|e| TrustRefusal::Failed(format!("no name for the signature: {e:?}")))?;
        let signature = fetched
            .proofs
            .proof(&name, MAX_SIGNATURE_BYTES)
            .map_err(|fault| TrustRefusal::Failed(format!("{name}: {fault:?}")))?;
        // One clock: the signature and the claims are judged at the caller's `now`, never at one of this object's own.
        let now = UNIX_EPOCH
            .checked_add(Duration::from_secs(fetched.now))
            .ok_or_else(|| {
                TrustRefusal::Failed("the time of the check is out of range".to_owned())
            })?;
        // The fingerprint is not carried by `Vouched`; that a trusted key signed is what counts.
        self.keys
            .signer_at(fetched.file, signature.as_deref(), now)
            .map_err(Why::from)?;
        // A signature made for a package is no catalog signature.
        let purpose =
            Purpose::parse(CATALOG_PURPOSE).map_err(|e| TrustRefusal::Failed(format!("{e:?}")))?;
        if let Some(signature) = signature.as_deref() {
            Named::of(signature)
                .and_then(|named| named.must_be(&purpose))
                .map_err(|e| TrustRefusal::Failed(format!("{e:?}")))?;
        }
        let digest = Digest::of(fetched.file);
        freshness(fetched.claims, &digest, fetched.memory, fetched.now)?;
        Ok(Vouched::by(self, fetched.claims.serial, digest))
    }
}
