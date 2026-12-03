#!/usr/bin/env python3
"""Apply a LaunchMyGames OSS patch series (and optional Wine overlay headers) cleanly.

Verifies the SHA-256 digest of every patch and overlay listed in PATCHES.json before
applying it to a clean upstream git checkout at the pinned baseCommit.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run_git(repo: Path, *args: str) -> str:
    res = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed ({res.returncode}):\n{res.stderr or res.stdout}")
    return res.stdout.strip()


def apply_component(repo_root: Path, patch_dir: Path, target_checkout: Path, *, overlay_dir: Path | None = None) -> None:
    meta = json.loads((patch_dir / "PATCHES.json").read_text(encoding="utf-8"))
    expected_commit = meta["baseCommit"]
    actual_commit = run_git(target_checkout, "rev-parse", "HEAD")
    if actual_commit != expected_commit:
        raise RuntimeError(f"Target checkout HEAD {actual_commit} != expected baseCommit {expected_commit}")
    if run_git(target_checkout, "status", "--porcelain"):
        raise RuntimeError(f"Target checkout is dirty: {target_checkout}")

    for ov in meta.get("overlays", []):
        src = (overlay_dir or (repo_root / "include/wine")) / ov["file"]
        if not src.is_file():
            raise RuntimeError(f"Missing overlay file: {src}")
        digest = sha256_file(src)
        if digest != ov["sha256"]:
            raise RuntimeError(f"Overlay checksum mismatch for {ov['file']}: {digest} != {ov['sha256']}")
        dst = target_checkout / ov["destination"]
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    for entry in meta["patches"]:
        patch_path = patch_dir / entry["file"]
        if not patch_path.is_file():
            raise RuntimeError(f"Missing patch file: {patch_path}")
        digest = sha256_file(patch_path)
        if digest != entry["sha256"]:
            raise RuntimeError(f"Patch checksum mismatch for {entry['file']}: {digest} != {entry['sha256']}")
        run_git(target_checkout, "apply", "--whitespace=error-all", str(patch_path))

    print(f"Applied {len(meta['patches'])} {meta['component']} patches cleanly onto {target_checkout}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path, required=True, help="Clean upstream git checkout at pinned baseCommit")
    parser.add_argument("--component", choices=("auto", "dxmt", "wine"), default="auto")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    if args.component == "auto":
        if (repo_root / "patches/PATCHES.json").is_file():
            patch_dir = repo_root / "patches"
        else:
            raise SystemExit("Specify --component dxmt or --component wine for unified offer repositories")
    else:
        patch_dir = repo_root / "patches" / args.component
        if not (patch_dir / "PATCHES.json").is_file():
            patch_dir = repo_root / "patches"

    overlay_dir = repo_root / "include/wine" if (repo_root / "include/wine").is_dir() else None
    apply_component(repo_root, patch_dir, args.checkout.expanduser().resolve(), overlay_dir=overlay_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
