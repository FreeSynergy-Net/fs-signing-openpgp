//! Pattern: Adapter – `fs-lib-signature` behind the contracts `signing` and `catalogs`: the keys that are trusted
//! ([`TrustedKeys`]), the verifier object for detached signatures ([`OpenPgpDetached`]) and the trust object for a
//! signed catalog file ([`OpenPgpCatalog`]). There is no `OpenPGP` code in this crate: every cryptographic and key
//! validity decision (expiry, revocation, key flags, algorithms) is the library's.
//!
//! Deliberately not here: sources, delivery and the memory of accepted serials (`fs-module-catalog`), installing, key
//! storage, signing (release package S-1), and any verifier for unsigned files.
#![deny(missing_docs)]

mod detached;
mod fresh;
mod keys;
mod measure;
mod reason;
#[cfg(feature = "testkeys")]
pub mod testkeys;
mod trust_openpgp;

pub use detached::{MAX_ARTIFACT_BYTES, OpenPgpDetached};
pub use fresh::{Floor, freshness};
pub use fs_lib_signature::{KeyError, Refusal, SignatureOutcome};
pub use keys::{MAX_SIGNATURE_BYTES, TrustedKeys};
pub use measure::digest_of;
pub use trust_openpgp::{OPENPGP_CATALOG, OpenPgpCatalog};
