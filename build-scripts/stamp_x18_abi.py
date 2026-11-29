#!/usr/bin/env python3
"""Stamp Wine's native ARM64 entry points for XNU's public legacy x18 ABI."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from _harness import (
    ARM64_X18_ABI_MINIMUM_MACOS,
    ARM64_X18_ABI_SDK,
    HarnessError,
    format_macos_version,
    stamp_arm64_x18_abi_sdk,
    validate_arm64_x18_abi_host_executables,
)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "rewrite only LC_BUILD_VERSION.sdk on thin ARM64 Wine host executables; "
            "the caller must re-sign every stamped file"
        )
    )
    parser.add_argument(
        "--check-root",
        type=Path,
        help="validate both locked Wine host entry points beneath an install root",
    )
    parser.add_argument("paths", nargs="*", type=Path, help="host executables to stamp")
    args = parser.parse_args()

    try:
        if args.check_root is not None:
            if args.paths:
                raise HarnessError("--check-root cannot be combined with stamp paths")
            errors = validate_arm64_x18_abi_host_executables(args.check_root)
            if errors:
                raise HarnessError("; ".join(errors))
            print(
                "ProtonMac x18 ABI host contract PASS: "
                f"minos={format_macos_version(ARM64_X18_ABI_MINIMUM_MACOS)} "
                f"SDK={format_macos_version(ARM64_X18_ABI_SDK)}"
            )
            return 0
        if not args.paths:
            raise HarnessError("provide at least one host executable or --check-root")
        for path in args.paths:
            stamp_arm64_x18_abi_sdk(path)
            print(f"stamped x18 ABI SDK {format_macos_version(ARM64_X18_ABI_SDK)}: {path}")
        return 0
    except HarnessError as error:
        print(f"stamp_x18_abi: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
