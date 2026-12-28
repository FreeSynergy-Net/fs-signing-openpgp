//! Pattern: Adapter – the OpenPGP check (module `check`) behind the contracts `signing` and `catalogs`: the keys that are trusted
//! ([`TrustedKeys`]), the verifier object for detached signatures ([`OpenPgpDetached`]) and the trust object for a
//! signed catalog file ([`OpenPgpCatalog`]). Every cryptographic and key validity decision (expiry, revocation, key flags, algorithms) is made in the
//! module `check`; `purpose.rs` only reads the purpose notation.
//!
//! Deliberately not here: the SHA-256 (`Digest::of`, contract `signing`), the serial, fork and expiry rule (`freshness`,
//! contract `catalogs`), sources, delivery and the memory of accepted serials (`fs-module-catalog`), installing, key
//! storage, signing (release package S-1), and any verifier for unsigned files.
#![deny(missing_docs)]

mod check;
mod detached;
mod keys;
mod purpose;
mod reason;
#[cfg(feature = "testkeys")]
pub mod testkeys;
mod trust_openpgp;

pub use check::{
    KeyError, PgpVerifier, Refusal, SignatureOutcome, SignaturePolicy, SignatureVerifier,
    TRUSTED_FINGERPRINT,
};
pub use detached::{MAX_ARTIFACT_BYTES, OpenPgpDetached};
pub use keys::{MAX_SIGNATURE_BYTES, TrustedKeys};
pub use trust_openpgp::{OPENPGP_CATALOG, OpenPgpCatalog};
