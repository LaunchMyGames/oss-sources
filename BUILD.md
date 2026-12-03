# End-to-End LGPL-2.1 §4(d) Rebuild & Relink Guide

## 1. Materialize Wine (wine-11.11 @ `f6c044e1890e84a4aa5e77e76ba7276a615630e1`)

```bash
git clone https://gitlab.winehq.org/wine/wine.git wine-src
git -C wine-src checkout f6c044e1890e84a4aa5e77e76ba7276a615630e1
python3 scripts/apply_series.py --component wine --checkout wine-src
```

Configure and build Wine for ARM64EC/AArch64/i386 against the locked OSS dependencies in `locks/`
(FreeType, libpng, Wine TLS closure, non-patented GStreamer/GLib/LGPL FFmpeg, SDL2, MoltenVK, Wine Mono).

## 2. Materialize DXMT (main@50102f9 @ `50102f994b406f58f56d5d09f2ad20f9b90390a2`)

```bash
git clone --recursive https://github.com/3Shain/dxmt.git dxmt-src
git -C dxmt-src checkout 50102f994b406f58f56d5d09f2ad20f9b90390a2
git -C dxmt-src submodule update --init --recursive
python3 scripts/apply_series.py --component dxmt --checkout dxmt-src
```

Configure and build DXMT with Meson (`-DDXMT_NO_PRIVATE_API`, `-Dwine_builtin_dll=true`,
`-Denable_d3d12=true`, `-Dwine_install_path="$WINE_INSTALL_PREFIX"`).

## 3. Relink / Replace in a LaunchMyGames Runtime

All LGPL components are strictly decoupled from LaunchMyGames's optional proprietary native sidecars
(`libdxmt_dxil.dylib`, `liblaunchmygames_framegen.dylib`, `liblaunchmygames_telemetry.dylib`), which are
loaded exclusively via `dlopen()` when present and degrade cleanly when absent. Replace the rebuilt
LGPL `.so`/`.dll` binaries in `<runtime>/`, update `RendererBundle.json` hashes if replacing DXMT
components, and locally ad-hoc sign modified Mach-O binaries (`codesign --force --sign - <file>`).
