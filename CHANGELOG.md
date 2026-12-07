# Changelog

Version = tag (number scheme 0.N.x: appending = x, a break = N). No tag is set by the work branch.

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
