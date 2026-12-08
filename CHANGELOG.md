# Changelog

Version = tag (number scheme 0.N.x: appending = x, a break = N). No tag is set by the work branch.

## Unreleased

### English

- Contract: fs-kernel-interfaces c4c42e60 (v0.6.1). Pin only, no code change.
- Contract: fs-kernel-interfaces 14ae29a3 (0.6.0). Pin only, no code change.
- Contracts pinned to fs-kernel-interfaces 1c94220f. The SHA-256 is `Digest::of` and the serial, fork and expiry rule is `freshness`/`Floor` of the contracts: `digest_of`, `freshness` and `Floor` are no longer exported here, `sha2` is no dependency any more.
- `openpgp-catalog` judges the signature at `Fetched::now`, the same clock as the expiry (new: `TrustedKeys::signer_at`). A signature more than a day ahead of that time, or expired by then, is refused.
- Written with the help of Claude (Anthropic).

### Deutsch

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
