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

## Kernel wave (25.12.2026)

- [ ] Standing check: does this crate still mix concerns, should it split or merge? Today: src 605 lines in 7 files plus 81 lines of unit tests (largest detached.rs 98, keys.rs 97, reason.rs 87), tests 611 lines (verify.rs 228, catalog.rs 215, key_validity.rs 172). Two objects of two contracts (`openpgp-detached` for `signing`, `openpgp-catalog` for `catalogs`) share one key set and one reason mapping; that is one concern (OpenPGP trust), so no split now. The only foreign piece is `purpose.rs` (OpenPGP packet reading, card above: into fs-lib-signature). Dependents found in the local checkouts: fs-module-packages (fs-package-service, main; the kernel-wave head of that module has dropped it until a head of this crate exists, its card "signature check back"); the catalog module is named in the cards above. Answer again at every minor.
- [ ] `openpgp-catalog` still makes its `catalog` purpose from a literal and the `Vouched` of catalogs 0.10.0 carries no `Verified`; when the contract gives `Vouched` the one `Verified` with the catalog purpose, this object hands it over (no change before the contract has it).
- [ ] 28.12. Move card (no-libraries rule): the code of the library `fs-lib-signature` (about 1 600 lines of OpenPGP signature reading and checking) moves into this crate family as the one OpenPGP home, with its tests and kit rows unchanged (security class: two advisor rows). Read the library's consumers first and move them in the SAME wave (no re-export, no copy, no pointer crate); when their count is 0 the library repo gets no further release and the user archives it. Owner of the move: the signing family owner (C3 per the ruling).
