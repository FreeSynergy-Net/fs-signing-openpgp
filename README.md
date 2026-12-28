# fs-signing-openpgp

The OpenPGP objects of FreeSynergy, with the OpenPGP check inside (module `check`, moved from the former library `fs-lib-signature`; detached signatures, RFC 9580 / RFC 4880). Whether a key may be used (expiry, revocation, key flags, algorithms) is decided in that module.

- `TrustedKeys`: the built-in release key, plus or instead of chosen public keys.
- `openpgp-detached` (`OpenPgpDetached`, trait `Verifier`): hash first, then the signature over the same bytes.
- `openpgp-catalog` (`OpenPgpCatalog`, trait `SourceTrust`): the signature `<catalog>.asc`, then serial, fork and expiry (`freshness` of the contract), both at the time the caller hands in. `openpgp-detached` gets no time from its contract and judges by the system clock.

There is no verifier for unsigned files. The feature `testkeys` makes throwaway keys for tests only.

Not here: catalog sources, delivery and the memory of accepted serials (`fs-module-catalog`), installing, key storage, signing.

Not released and not published.

Moved from `fs-module-catalog`. Pattern: Adapter. Licence: MIT OR Apache-2.0. Claude (Anthropic) helped write this code.
