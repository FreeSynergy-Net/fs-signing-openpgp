# Changelog

Version = tag (number scheme 0.N.x: appending = x, a break = N). No tag is set by the work branch.

## 0.5.0

- The OpenPGP signature check of the library `fs-lib-signature` (about 1 600 lines: `SignatureVerifier`, `SignaturePolicy`, the rPGP adapter `PgpVerifier` with the built-in release key, the key rules for expiry, revocation, key flags and algorithms) moved INTO this crate as the module `check` (AI-assisted by Claude Sonnet 5.5; Changed, security class; no-libraries rule): code, tests and kit rows are the library's, only the paths changed (`crate::check::...`; tests `tests/check_*.rs`, keys `keys/`). The crate no longer depends on `fs-lib-signature`; the root re-exports `KeyError`, `Refusal`, `SignatureOutcome` as before and now also `PgpVerifier`, `SignaturePolicy`, `SignatureVerifier`, `TRUSTED_FINGERPRINT`. One match arm for an unknown answer of the check is gone (the type is local now, so no wildcard is needed). Consumers of the library move in the same wave; the library repo gets no further release.
- Working version, only lightly tested, may change (pre-V1; AI-written, Claude Sonnet 5.5). The break of this version is the one below: the minimums move to the kernel-wave contract line.

- Changed (breaking; AI-written, Claude Opus 5.5): the minimums are raised to the kernel-wave contract line (`fs-kernel-signing` 0.9.0, `fs-kernel-catalogs` 0.10.0, `fs-kernel-registry` 0.8.7); `openpgp-detached` hands the purpose of the request to `Verified::by`, so the proof records the purpose that held (a test checks it). Every refusal is unchanged.

## 0.4.0

### English

- Working version, only lightly tested, may change (pre-V1). Changed (breaking): the minimums are raised to the 0.9 contract line (`fs-kernel-catalogs` 0.9.0, `fs-kernel-signing` 0.8.7; `fs-kernel-registry` stays 0.8.6), so the registry copy of this crate no longer drags the 0.8 contracts into a graph. AI-assisted by Claude Sonnet 5.5.

## 0.3.0

### English

- Working version, only lightly tested, may change (pre-V1). Changed (breaking): the contract crates are the 0.8 family (`fs-kernel-catalogs`, `fs-kernel-registry` and `fs-kernel-signing` 0.8.6 from the registry; the 0.7 copies of this crate in the registry made two versions of the contracts in one graph). Pin only, no code change. AI-assisted by Claude Sonnet 5.5.

## 0.2.0

### English

- Working version, only lightly tested, may change (pre-V1).
- Ported to the 0.7.0 contracts (`fs-kernel-signing`, `-catalogs`, `-registry` from the registry). Breaking: `OpenPgpDetached` implements the 0.7.0 `Verifier` (a request carries the expected `Purpose` and the caller's clock; `Verified` and `UnknownKey` carry a `Fingerprint`); `openpgp-catalog` reads the new `Memory` instead of `Seen`, and refuses a catalog file whose signature was not made for the purpose `catalog`; `testkeys::sign` takes the purposes the signature names. No 0.6 compatibility layer.
- A signature counts only if its hashed notation `purpose@freesynergy.net` names exactly the expected purpose (`WrongPurpose`, `SeveralPurposes`); a signature that ran out is `Expired`. The notation is read in `src/purpose.rs` (card: move into fs-lib-signature).
- rust-version 1.95 (the 0.7.0 kernel tree needs it).
- Contract: fs-kernel-interfaces c4c42e60 (v0.6.1). Pin only, no code change.
- Contract: fs-kernel-interfaces 14ae29a3 (0.6.0). Pin only, no code change.
- Contracts pinned to fs-kernel-interfaces 1c94220f. The SHA-256 is `Digest::of` and the serial, fork and expiry rule is `freshness`/`Floor` of the contracts: `digest_of`, `freshness` and `Floor` are no longer exported here, `sha2` is no dependency any more.
- `openpgp-catalog` judges the signature at `Fetched::now`, the same clock as the expiry (new: `TrustedKeys::signer_at`). A signature more than a day ahead of that time, or expired by then, is refused.
- Written with the help of Claude (Anthropic).

### Deutsch

- 0.2.0 (bricht, Arbeitsstand vor V1, nur leicht getestet, kann sich ändern): auf die 0.7.0-Verträge umgestellt. `OpenPgpDetached` setzt den neuen `Verifier` um (Zweck und Uhr der Anfrage, `Fingerprint`); `openpgp-catalog` liest `Memory` statt `Seen` und verlangt den Zweck `catalog`; rust-version 1.95. Keine 0.6-Kompatibilitätsschicht.
- Vertrag: fs-kernel-interfaces c4c42e60 (v0.6.1). Nur der Pin, kein Code geaendert.
- Vertrag: fs-kernel-interfaces 14ae29a3 (0.6.0). Nur der Pin, kein Code geaendert.
- Verträge fest auf fs-kernel-interfaces 1c94220f. Der SHA-256 ist `Digest::of` und die Regel für Seriennummer, Gabelung und Ablauf ist `freshness`/`Floor` der Verträge: `digest_of`, `freshness` und `Floor` werden hier nicht mehr exportiert, `sha2` ist keine Abhängigkeit mehr.
- `openpgp-catalog` beurteilt die Signatur zum Zeitpunkt `Fetched::now`, dieselbe Uhr wie für den Ablauf (neu: `TrustedKeys::signer_at`). Eine Signatur, die diesem Zeitpunkt mehr als einen Tag voraus ist oder bis dahin abgelaufen ist, wird abgelehnt.
- Mit Hilfe von Claude (Anthropic) geschrieben.

## 0.1.0

### English

- First version in its own repository: `TrustedKeys`, the verifier `openpgp-detached`, the catalog trust object `openpgp-catalog` and the rule for serial, fork and expiry, moved from fs-module-catalog @ 96dea2d1 (first commit byte-equal).
- Uses fs-lib-signature 0.2.0: expired keys, revoked subkeys, keys not made for signing and untrusted keys are refused as `UnknownKey` with the reason; a signature that breaks another rule, and any answer this crate does not know, as `Failed`. A signature of another key was `Invalid` before and is `UnknownKey` now.
- Contracts pinned to fs-kernel-interfaces c28cb5f8.
- Feature `testkeys`: generated throwaway keys for tests.
- Written with the help of Claude (Anthropic).

### Deutsch

- Erste Fassung im eigenen Repository: `TrustedKeys`, der Verifier `openpgp-detached`, das Vertrauensobjekt `openpgp-catalog` und die Regel für Seriennummer, Gabelung und Ablauf, aus fs-module-catalog @ 96dea2d1 verschoben (erster Commit byte-gleich).
- Nutzt fs-lib-signature 0.2.0: abgelaufene Schlüssel, widerrufene Unterschlüssel, nicht zum Signieren gedachte und fremde Schlüssel werden als `UnknownKey` mit Grund abgelehnt; eine Signatur, die eine andere Regel verletzt, und jede unbekannte Antwort als `Failed`. Eine Signatur eines anderen Schlüssels war vorher `Invalid` und ist jetzt `UnknownKey`.
- Verträge fest auf fs-kernel-interfaces c28cb5f8.
- Feature `testkeys`: erzeugte Wegwerf-Schlüssel für Tests.
- Mit Hilfe von Claude (Anthropic) geschrieben.
