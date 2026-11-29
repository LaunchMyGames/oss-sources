# ProtonMac 1.0.2 — Open-Source Software (OSS) Source Bundle

This archive provides the complete corresponding open-source software, patch series,
and build instructions for the LGPL/MIT/Apache/BSD components redistributed with
ProtonMac 1.0.2.

## Included Open-Source Components

- **Wine (wine-11.11 @ `f6c044e1890e84a4aa5e77e76ba7276a615630e1`)** — LGPL-2.1-or-later (`patches/wine/`, 331 ordered patches + `include/wine/` ABI headers)
- **DXMT (main@50102f9 @ `50102f994b406f58f56d5d09f2ad20f9b90390a2`)** — LGPL-2.1-or-later (`patches/dxmt/`, 103 ordered patches)
- **Bundled OSS dependencies (`dependencies/` & `provenance/`):**
  - FreeType (FTL / GPLv2; *Portions of this software are copyright © The FreeType Project (www.freetype.org). All rights reserved.*)
  - libpng (libpng license)
  - Wine TLS closure: GnuTLS, GMP, Nettle, libidn2, libtasn1, libunistring (LGPL / GPLv3+ / dual)
  - Non-patented GStreamer, GLib, and LGPL FFmpeg closure (Apple VideoToolbox/AudioToolbox; zero patented codecs)
  - Wine Mono, DXMT static zstd (BSD-3-Clause), SDL2 (zlib), MoltenVK (Apache-2.0)

## Rebuilding & Replacing LGPL Components (LGPL-2.1 §4(d))

Both Wine (`lib/wine/aarch64-unix/*.so`, `lib/wine/aarch64-windows/*.dll`) and DXMT
(`lib/protonmac/renderers/dxmt/wine/aarch64-unix/winemetal.so`, `d3d10core.dll`,
`d3d11.dll`, `d3d12.dll`, `d3d12core.dll`, `dxgi.dll`, `winemetal.dll`, `_nvngx.dll`,
`nvngx.dll`, `nvapi64.dll`) are strictly decoupled from ProtonMac's proprietary native
sidecars.

Optional proprietary native sidecars (`libdxmt_dxil.dylib`, `libprotonmac_framegen.dylib`,
`libprotonmac_telemetry.dylib`) are loaded dynamically at runtime via `dlopen()` when
present and degrade cleanly to no-op when absent.

To materialize and rebuild the LGPL components from this source offer:

1. Extract `upstream/wine-*.tar.gz` and `upstream/dxmt-*.tar.gz` (or clone the pinned upstream commits).
2. Copy `include/wine/*.h` into the Wine source tree's `include/wine/` directory.
3. Apply `patches/wine/series` in exact order (`git apply --whitespace=error-all`)
   and `patches/dxmt/series` in exact order (`git apply --whitespace=error-all`).
4. Build Wine with `--enable-archs=arm64ec,aarch64,i386 --with-mingw=clang` and DXMT
   with Meson (`-DDXMT_NO_PRIVATE_API`, `-Dwine_builtin_dll=true`, `-Denable_d3d12=true`).
5. Replace the corresponding LGPL `.so` / `.dll` files inside a ProtonMac runtime bundle
   (updating `RendererBundle.json` checksums and re-signing locally if required by macOS).
