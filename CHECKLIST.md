# Checklist fs-signing-openpgp

What is left to complete THIS repo (see the central checklist for items that change several repos).

- [x] 2026-12-15 Port to the 0.7.0 contracts: `Verifier` with purpose, clock and `Fingerprint`; `SourceTrust` with `Memory`.
- [ ] Move the purpose-notation reader (`src/purpose.rs`) into fs-lib-signature, so this crate holds no OpenPGP code again.
- [ ] Run the `fs-kernel-signing` conformance kit (`conformance` feature) once an OpenPGP `Signer` exists (release package S-1); the kit needs a signer and a stage, which this crate does not have.
- [ ] Pin fs-lib-signature to its registry version once 0.2.0 is served (today a git rev).
- [ ] V1 security: `load()` checks `symlink_metadata` and then opens by path (TOCTOU). Open with O_NOFOLLOW or check the opened handle; add a Windows reparse-point test (the symlink case in tests/verify.rs is unix-only today).
- [ ] 2026-12-15 N1: add a test for a purpose notation in the unhashed area (it must not count as a purpose).
- [ ] 2026-12-15 N2: the `catalog` purpose value comes from the contract (`Purpose`), not from a literal in this crate.
- [ ] 2026-12-15 N3: the crate has no `windows` CI job; add it (section 4, Windows always on).
- [ ] 21.12. Catalog module pins an unreviewed head · land the signing repo by fast-forward or re-pin the module
- [ ] 21.12. Conformance kit not run · The signing crate's conformance kit is not run because it needs a signer and a stage this crate does not have; waits for the signing package
- [ ] 21.12. Design card O1 (contract delta by the second reviewer) must be closed before the first tag · open
- [ ] 21.12. Digest function (Digest::of, measure) and freshness plus floor replace the old helper before the first tag; floor digest is mandatory, a series without a hash counts as first contact with a warning · open: waits on fs-kernel-interfaces commit 1c94220f
- [ ] 21.12. Expiry rule put into the source profile, and one clock only (card O3) · open
- [ ] 21.12. First signing repository · The first repository for signing is fs-signing-openpgp; signing kinds follow the pattern fs-signing-<kind>
- [ ] 21.12. TOCTOU card · a time-of-check to time-of-use card on the openpgp signing path
- [ ] 21.12. Move to 0.7.0 of the signing and catalog kernels · The same breaking changes as the package command library.
- [ ] 21.12. Annotated release tag v0.2.0 needed · The registry index takes annotated tags on main only; cut an annotated v0.2.0.
- [ ] 21.12. Signing crate ports and cards · Purpose-based verification, the catalog requires the catalog purpose; checklist items one to three are pushed on a branch. (started)
