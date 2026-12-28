//! Pattern: Strategy (`SignatureVerifier`) with an Adapter (`PgpVerifier`, rPGP behind it) and a Specification (`SignaturePolicy`).
//!
//! Checks detached `OpenPGP` signatures (RFC 9580, RFC 4880). Trusts only the keys it is given; the built-in release key is
//! `PgpVerifier::builtin`. Every cryptographic and key validity decision (expiry, revocation, key flags, algorithms) is made here.

mod components;
pub mod pgp;
mod rules;
pub mod signature;

pub use pgp::{KeyError, PgpVerifier};
pub use signature::{
    Refusal, SignatureOutcome, SignaturePolicy, SignatureVerifier, TRUSTED_FINGERPRINT,
};
