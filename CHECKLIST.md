# Checklist fs-signing-openpgp

What is left to complete THIS repo (see the central checklist for items that change several repos).

- [x] 2026-12-15 Port to the 0.7.0 contracts: `Verifier` with purpose, clock and `Fingerprint`; `SourceTrust` with `Memory`.
- [ ] Move the purpose-notation reader (`src/purpose.rs`) into fs-lib-signature, so this crate holds no OpenPGP code again.
- [ ] Run the `fs-kernel-signing` conformance kit (`conformance` feature) once an OpenPGP `Signer` exists (release package S-1); the kit needs a signer and a stage, which this crate does not have.
- [ ] Pin fs-lib-signature to its registry version once 0.2.0 is served (today a git rev).
- [ ] V1 security: `load()` checks `symlink_metadata` and then opens by path (TOCTOU). Open with O_NOFOLLOW or check the opened handle; add a Windows reparse-point test (the symlink case in tests/verify.rs is unix-only today).
- [ ] The dev-dependency `fs-texts-pack` of fs-module-catalog is a git pin (tests only, stripped at packaging): move it to a registry pin when the crate is published.
