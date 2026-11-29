#!/usr/bin/env python3
"""Normalize and bind the native DXMT bridge's content-derived Mach-O UUID."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

from _harness import HarnessError, sha256_file
from macho_reproducibility import UUID_NORMALIZATION, _normalize_reproducible_uuid
EXPECTED_BRIDGE_PATH = "lib/wine/aarch64-unix/winemetal.so"

EVIDENCE_KIND = "protonmac-dxmt-native-bridge-normalization"


def _write_read_only_exclusive(document: dict[str, Any], output: Path) -> None:
    output = output.expanduser().resolve()
    if output.parent.is_symlink() or not output.parent.is_dir():
        raise HarnessError(f"native-bridge evidence parent must be a regular directory: {output.parent}")
    payload = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor: int | None = None
    try:
        descriptor = os.open(output, flags, 0o444)
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(descriptor)
        os.fchmod(descriptor, 0o444)
    except FileExistsError as error:
        raise HarnessError(f"refusing to overwrite native-bridge evidence: {output}") from error
    except OSError as error:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
            descriptor = None
        output.unlink(missing_ok=True)
        raise HarnessError(f"cannot publish native-bridge evidence {output}: {error}") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def normalize_dxmt_native_bridge(bridge: Path, output: Path | None = None) -> dict[str, Any]:
    raw = bridge.expanduser()
    if raw.is_symlink() or not raw.is_file():
        raise HarnessError(f"DXMT native bridge must be a regular non-symlink file: {raw}")
    path = raw.resolve(strict=True)
    if path.stat().st_nlink != 1:
        raise HarnessError(f"DXMT native bridge must not be hard-linked: {path}")
    pre_sha256 = sha256_file(path)
    pre_size = path.stat().st_size
    normalization = _normalize_reproducible_uuid(path)
    if normalization.get("algorithm") != UUID_NORMALIZATION:
        raise HarnessError("native bridge used an unexpected UUID-normalization algorithm")
    post_sha256 = sha256_file(path)
    if normalization.get("postNormalizationSha256") != post_sha256:
        raise HarnessError("native bridge normalization record does not bind its output")
    document = {
        "schemaVersion": 1,
        "kind": EVIDENCE_KIND,
        "relativePath": EXPECTED_BRIDGE_PATH,
        "preNormalization": {"sha256": pre_sha256, "size": pre_size},
        "normalization": normalization,
        "postNormalization": {"sha256": post_sha256, "size": path.stat().st_size},
    }
    if output is not None:
        _write_read_only_exclusive(document, output)
    return document


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Normalize one native DXMT bridge to a reproducible retained LC_UUID."
    )
    parser.add_argument("--bridge", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        document = normalize_dxmt_native_bridge(args.bridge, args.output)
        print(json.dumps(document, indent=2, sort_keys=True))
        return 0
    except HarnessError as error:
        parser.error(str(error))


if __name__ == "__main__":
    raise SystemExit(main())
