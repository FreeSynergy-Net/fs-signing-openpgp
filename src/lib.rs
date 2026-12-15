//! Pattern: Adapter – `fs-lib-signature` behind the contracts `signing` and `catalogs`: the keys that are trusted
//! ([`TrustedKeys`]), the verifier object for detached signatures ([`OpenPgpDetached`]) and the trust object for a
//! signed catalog file ([`OpenPgpCatalog`]). There is next to no `OpenPGP` code in this crate (only the reader of the purpose notation, `purpose.rs`): every cryptographic and key
//! validity decision (expiry, revocation, key flags, algorithms) is the library's.
//!
//! Deliberately not here: the SHA-256 (`Digest::of`, contract `signing`), the serial, fork and expiry rule (`freshness`,
//! contract `catalogs`), sources, delivery and the memory of accepted serials (`fs-module-catalog`), installing, key
//! storage, signing (release package S-1), and any verifier for unsigned files.
#![deny(missing_docs)]

mod detached;
mod keys;
mod purpose;
mod reason;
#[cfg(feature = "testkeys")]
pub mod testkeys;
mod trust_openpgp;

pub use detached::{MAX_ARTIFACT_BYTES, OpenPgpDetached};
pub use fs_lib_signature::{KeyError, Refusal, SignatureOutcome};
pub use keys::{MAX_SIGNATURE_BYTES, TrustedKeys};
pub use trust_openpgp::{OPENPGP_CATALOG, OpenPgpCatalog};
