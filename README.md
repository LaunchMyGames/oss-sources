# Launch My Games Open-Source Compliance & Written Offer (`launchmygames-oss-offer`)

Unified LGPL-2.1-or-later corresponding source & compliance repository for Launch My Games 0.6.0.

## Contents

- [`LICENSE`](LICENSE) — Complete verbatim GNU Lesser General Public License v2.1
- [`WRITTEN_OFFER.md`](WRITTEN_OFFER.md) — Formal LGPL-2.1 §6(b) 3-year written source offer
- [`BUILD.md`](BUILD.md) — End-to-end LGPL-2.1 §4(d) rebuild and relinking guide
- [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) — Complete third-party open-source attribution notices
- `patches/dxmt/` — 1 clean LGPL DXMT patches onto `50102f994b406f58f56d5d09f2ad20f9b90390a2` (`main@50102f9`)
- `patches/wine/` — 1 clean LGPL Wine patches onto `f6c044e1890e84a4aa5e77e76ba7276a615630e1` (`wine-11.11`)
- `include/wine/` — 6 Wine ABI overlay headers
- `locks/` — Sanitized SHA-256 lock manifests for all open-source dependencies
- `scripts/apply_series.py` — Standalone checksum-verifying patch applicator
- `MANIFEST.json` — SHA-256 manifest of every file in this repository
