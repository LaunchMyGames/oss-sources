# Launch My Games — Open-Source Corresponding Source (`Engine 1.0.2`)

[![License: LGPL-2.1-or-later](https://img.shields.io/badge/License-LGPL%202.1%2B-blue.svg)](LICENSE)
[![Release: Engine 1.0.2](https://img.shields.io/badge/Release-Engine%201.0.2-brightgreen.svg)](https://github.com/LaunchMyGames/oss-sources/releases/tag/engine-1.0.2)

This repository publishes the complete, verifiable, unobfuscated **LGPL-2.1 §4(d) & §6(a)/(b) corresponding source code**, ordered patch series, ABI headers, lock manifests, build scripts, and rebuild/relinking instructions for every open-source component redistributed in **Launch My Games Engine 1.0.2**.

Community bug fixes, Wine/DXMT compatibility PRs, and upstreaming efforts are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

---

## What’s Included

| Path | Contents |
|---|---|
| [`patches/wine/`](patches/wine/) | **331 ordered Wine patches** (`patches/wine/series`) on top of upstream Wine `wine-11.11` (`f6c044e1890e84a4aa5e77e76ba7276a615630e1`) |
| [`patches/dxmt/`](patches/dxmt/) | **103 ordered DXMT patches** (`patches/dxmt/series`) on top of upstream DXMT `main@50102f9` (`50102f994b406f58f56d5d09f2ad20f9b90390a2`) |
| [`include/wine/`](include/wine/) | Wine ARM64EC / WoW64 shadow-address & bootstrap ABI overlay headers |
| [`provenance/`](provenance/) | Exact SHA-256 lock manifests for upstream Wine, DXMT, FreeType, libpng, GnuTLS TLS closure, GStreamer/GLib/LGPL FFmpeg, Wine Mono, SDL2, MoltenVK, and static zstd |
| [`build-scripts/`](build-scripts/) | Standalone open-source materialization, build, and validation scripts |
| [`MANIFEST.json`](MANIFEST.json) | SHA-256 checksum manifest covering every file in the source bundle |
| [`README-OSS-BUILD.md`](README-OSS-BUILD.md) | Step-by-step LGPL-2.1 §4(d) build and library replacement instructions |
| [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) | Full third-party copyright notices and license attributions |
| [`WRITTEN_OFFER.md`](WRITTEN_OFFER.md) | Formal 3-year LGPL-2.1 §6(b) written source offer |
| [**GitHub Release `engine-1.0.2`**](https://github.com/LaunchMyGames/oss-sources/releases/tag/engine-1.0.2) | Complete pinned upstream source archives (`wine-11.11-f6c044e1.tar.gz`, `dxmt-50102f99.tar.gz`) + **all 23 locked dependency source tarballs** (`545 MB`, including `wine-mono-11.1.0-src.tar.xz`, `ffmpeg-9.0.1.tar.xz`, `gstreamer-1.28.7.tar.xz`, `gnutls-3.8.13.tar.xz`) + `SHA256SUMS.txt` |

> **Why are the 25 large `.tar.xz` / `.tar.gz` archives on GitHub Releases instead of inside git?**  
> `wine-mono-11.1.0-src.tar.xz` alone is 357 MB (above GitHub’s 100 MB git object limit). Hosting all 25 exact upstream + dependency archives on [GitHub Release `engine-1.0.2`](https://github.com/LaunchMyGames/oss-sources/releases/tag/engine-1.0.2) keeps `git clone` fast (~10 MB) while guaranteeing 100% self-hosted LGPL §6(a) availability with matching SHA-256 sums in [`RELEASE-ASSETS-SHA256SUMS.txt`](RELEASE-ASSETS-SHA256SUMS.txt).

---

## Clean LGPL Boundary & Dynamic Relinking (LGPL-2.1 §4(d))

We take LGPL-2.1 boundaries seriously:

- **Open-source components (LGPL / MIT / Apache-2.0 / BSD / zlib):** Wine (`lib/wine/aarch64-unix/*.so`, `lib/wine/aarch64-windows/*.dll`), DXMT (`winemetal.so`, `d3d10core.dll`, `d3d11.dll`, `d3d12.dll`, `d3d12core.dll`, `dxgi.dll`, `winemetal.dll`, `_nvngx.dll`, `nvngx.dll`, `nvapi64.dll`), FEX-Emu (MIT), MoltenVK (Apache-2.0), non-patented GStreamer / GLib / LGPL FFmpeg (zero `x264`/`x265`/`fdk-aac`), Wine Mono, SDL2, FreeType, libpng, GnuTLS + TLS closure, and static zstd.
- **Proprietary components (closed source, cleanly separated):** The native macOS Swift launcher (`Launch My Games.app`) and optional native Metal sidecars (`libdxmt_dxil.dylib`, `libprotonmac_framegen.dylib`, `libprotonmac_telemetry.dylib`).
- **Strict dynamic decoupling:** Wine and DXMT never statically link proprietary code. Optional proprietary sidecars are resolved at runtime via `dlopen()` when present and degrade cleanly to no-op when absent. You can rebuild Wine or DXMT from this repository and drop your modified `.so`/`.dll` binaries directly into an installed Engine bundle (see [`README-OSS-BUILD.md`](README-OSS-BUILD.md)).

---

## Quick Verification & Materialization

```bash
# 1. Clone this repository
git clone https://github.com/LaunchMyGames/oss-sources.git
cd oss-sources

# 2. Download the pinned upstream Wine & DXMT source archives from Release engine-1.0.2
#    (or clone upstream directly at the exact commits in provenance/ProtonMacARM64ECProvenance.oss.lock.json)
gh release download engine-1.0.2 -R LaunchMyGames/oss-sources -p "wine-*.tar.gz" -p "dxmt-*.tar.gz" -p "SHA256SUMS.txt"

# 3. Verify archive checksums
shasum -a 256 -c SHA256SUMS.txt --ignore-missing

# 4. Extract Wine & DXMT, overlay headers, and apply ordered patch series
tar -xzf wine-11.11-f6c044e1.tar.gz
cp include/wine/*.h wine-11.11-f6c044e1/include/wine/
(cd wine-11.11-f6c044e1 && git init -q && while read -r p; do [ -n "$p" ] && git apply "../patches/wine/$p"; done < ../patches/wine/series)

tar -xzf dxmt-50102f99.tar.gz
(cd dxmt-50102f99 && git init -q && while read -r p; do [ -n "$p" ] && git apply "../patches/dxmt/$p"; done < ../patches/dxmt/series)
```

Full build flags and relinking steps are documented in [`README-OSS-BUILD.md`](README-OSS-BUILD.md).

---

## Licensing & Contact

- **Wine & DXMT patches:** Licensed under **LGPL-2.1-or-later** ([`LICENSE`](LICENSE)), matching upstream.
- **Full third-party notices:** [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)
- **Written offer & offline archive requests:** [support@launchmygames.app](mailto:support@launchmygames.app)
- **Game compatibility & bug reports:** [`LaunchMyGames/feedback`](https://github.com/LaunchMyGames/feedback/issues)
