# Contributing to Launch My Games Open-Source Components

We welcome community contributions to our Wine and DXMT patch series, build scripts, and Apple silicon compatibility fixes!

## How to Contribute

1. **Game compatibility fixes & patches:** Open a pull request against `patches/wine/` or `patches/dxmt/` (following `git format-patch` conventions and updating the corresponding `series` file), or open an issue describing the game, graphics API, and root cause.
2. **Upstreaming:** Our Wine and DXMT patches are licensed under **LGPL-2.1-or-later** to match upstream Wine and DXMT. Maintainers of upstream Wine, DXMT, and FEX are warmly encouraged to cherry-pick or adapt any patch in this repository under LGPL-2.1-or-later.
3. **LGPL & boundary checks:**
   - Do not add patented codec dependencies (`x264`, `x265`, `fdk-aac`, `faac`).
   - Keep Wine and DXMT strictly decoupled from proprietary modules (any optional hook must remain dynamic and cleanly optional).
   - Keep patch headers clean and reproducible.

## Reporting Bugs vs. Submitting Code

- For game compatibility reports, performance regressions, or game requests, please use [`LaunchMyGames/feedback`](https://github.com/LaunchMyGames/feedback/issues).
- For build, patch-application, or LGPL compliance issues, open an issue directly in [`LaunchMyGames/oss-sources`](https://github.com/LaunchMyGames/oss-sources/issues).
