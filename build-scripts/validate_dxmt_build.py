#!/usr/bin/env python3
"""Validate and bind one isolated public-API DXMT build.

The validator is deliberately post-install and fail closed. It accepts only
the complete matched DXMT renderer family, proves the PE/Mach-O architecture
split, verifies the native bridge's code signature, binds exact Meson options
and the materialized patch evidence, rejects known private Metal API strings,
then publishes a read-only evidence file with complete artifact hashes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
from pathlib import Path
from typing import Any

from _harness import (
    HarnessError,
    PE_MACHINE_ARM64EC,
    PE_MACHINE_I386,
    arm64_macho_slices,
    effective_pe_machine,
    load_json,
    sha256_file,
)
from macho_reproducibility import (
    UUID_NORMALIZATION,
    _format_uuid,
    _macho_uuid_layout,
)
from materialize_dxmt import (
    EXPECTED_BUILD_CONTRACT,
    EXPECTED_SERIES_ID,
    validate_dxmt_patch_series,
)
from materialize_forks import _tree_manifest

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PATCH_LOCK = ROOT / "Config/arm64ec-fex/ProtonMacDXMTPatchSeries.lock.json"
DEFAULT_WINE_SELECTOR_LOCK = ROOT / "Config/arm64ec-fex/ProtonMacSteamGamesForkSeries.lock.json"
EXPECTED_PE_PATHS = {
    "lib/wine/aarch64-windows/d3d10core.dll",
    "lib/wine/aarch64-windows/d3d11.dll",
    "lib/wine/aarch64-windows/dxgi.dll",
    "lib/wine/aarch64-windows/winemetal.dll",
}
EXPECTED_PE32_PATHS = {
    "lib/wine/i386-windows/d3d10core.dll",
    "lib/wine/i386-windows/d3d11.dll",
    "lib/wine/i386-windows/dxgi.dll",
    "lib/wine/i386-windows/winemetal.dll",
}
PE32_SELECTOR_PATCH_PATH = "Support/ARM64ECFork/patches/wine/0674-protonmac-i386-per-app-dxmt.patch"
PE32_SELECTOR_PATCH_ID = "protonmac-i386-per-app-dxmt-v1"
PE32_SELECTOR_PATCH_ORDER = 302
EXPECTED_BRIDGE_PATH = "lib/wine/aarch64-unix/winemetal.so"
EXPECTED_WINE_MACDRV_PROVIDER_PATH = "lib/wine/aarch64-unix/winemac.so"
EXPECTED_WINE_SURFACE_REGISTRY_PATH = "lib/wine/aarch64-unix/win32u.so"
EXPECTED_WINE_MACDRV_SYMBOL = "_protonmac_macdrv_metal_bridge_v1"
EXPECTED_WINE_SURFACE_REGISTRY_SYMBOL = "_add_window_client_surface"
FORBIDDEN_WINE_MACDRV_EXPORTS = {
    "_get_win_data",
    "_macdrv_functions",
    "_macdrv_view_create_metal_view",
    "_macdrv_view_get_metal_layer",
    "_macdrv_view_release_metal_view",
    "_release_win_data",
}
EXPECTED_MESON_ARGUMENTS = ["-DDXMT_NO_PRIVATE_API"]
EXPECTED_HOST_LINK_ARGUMENTS = ["-Wl,--no-insert-timestamp"]
EXPECTED_NATIVE_LINK_ARGUMENTS = [
    "-Wl,-reproducible",
    "-Wl,-no_deduplicate",
    "-Wl,-objc_stubs_small",
]


def pe32_selector_patch() -> dict[str, Any]:
    """Read the one reviewed PE32 selector identity from the canonical lock."""

    lock = load_json(_regular_file(DEFAULT_WINE_SELECTOR_LOCK, "Wine selector lock"))
    patches = lock.get("components", {}).get("wine", {}).get("patches", [])
    matches = [
        patch for patch in patches
        if isinstance(patch, dict)
        and patch.get("id") == PE32_SELECTOR_PATCH_ID
        and patch.get("order") == PE32_SELECTOR_PATCH_ORDER
        and patch.get("path") == PE32_SELECTOR_PATCH_PATH
    ]
    if (
        len(matches) != 1
        or not isinstance(matches[0].get("sha256"), str)
        or not re.fullmatch(r"[0-9a-f]{64}", matches[0]["sha256"])
    ):
        raise HarnessError("canonical Wine selector lock has no unique PE32 selector patch")
    return matches[0]


def active_pe32_selector(document: dict[str, Any]) -> dict[str, Any] | None:
    """Return the canonical selector only when evidence contains it exactly once."""

    patches = document.get("components", {}).get("wine", {}).get("patches", [])
    if not isinstance(patches, list):
        raise HarnessError("Wine selector evidence patches are malformed")
    canonical = pe32_selector_patch()
    related = [
        patch for patch in patches if isinstance(patch, dict)
        and (patch.get("id") == PE32_SELECTOR_PATCH_ID or patch.get("path") == PE32_SELECTOR_PATCH_PATH)
    ]
    if not related:
        return None
    if len(related) != 1 or related[0] != canonical:
        raise HarnessError("Wine selector evidence has an invalid or duplicate PE32 selector patch")
    return canonical


def valid_native_link_arguments(actual: object) -> bool:
    """Accept the locked native linker flags and only a pinned zstd/unwind suffix.

    Current builds append the SDK ``libunwind.tbd`` stub (binds ``_Unwind_*``
    to ``/usr/lib/system/libunwind.dylib`` instead of the native LLVM's
    ``libunwind.1.dylib``) and, when the LLVM needs zstd, the locked static
    ``libzstd.a`` (materialize_dxmt_native_link.py).  The legacy
    ``-L<prefix>/lib -lzstd`` suffix is still accepted so evidence of earlier
    pinned runtimes validates; the external-library audit rejects the host
    dylib it produced.
    """

    base = len(EXPECTED_NATIVE_LINK_ARGUMENTS)
    if actual == EXPECTED_NATIVE_LINK_ARGUMENTS:
        return True
    if not isinstance(actual, list) or actual[:base] != EXPECTED_NATIVE_LINK_ARGUMENTS \
            or not all(isinstance(value, str) for value in actual):
        return False
    suffix = actual[base:]
    if len(suffix) == 2 and suffix[0].startswith("-L") and suffix[0].endswith("/lib") \
            and suffix[1] == "-lzstd":
        return True
    return (
        len(suffix) in (1, 2)
        and suffix[0].startswith("/")
        and suffix[0].endswith("/usr/lib/system/libunwind.tbd")
        and (
            len(suffix) == 1
            or (
                suffix[1].startswith("/")
                and suffix[1].endswith("/build-inputs/dxmt-native-link/lib/libzstd.a")
            )
        )
    )


EXPECTED_PE_TIMESTAMP_POLICY = "zero-coff-and-debug-directory"
EXPECTED_NATIVE_NORMALIZATION_KIND = "protonmac-dxmt-native-bridge-normalization"
EXPECTED_MESON_OPTIONS = {
    "buildtype": "release",
    "debug": False,
    "optimization": "3",
    "enable_tests": False,
    "wine_builtin_dll": True,
}


def expected_meson_options(*, enable_d3d12: bool) -> dict[str, Any]:
    """Expected Meson options; nvapi and nvngx ride with D3D12 for DLSS/MetalFX."""
    return {
        **EXPECTED_MESON_OPTIONS,
        "enable_nvapi": enable_d3d12,
        "enable_nvngx": enable_d3d12,
    }
EXPECTED_HOST_COMPILERS = {
    "c": {
        "id": "clang",
        "exelist": ["arm64ec-w64-mingw32-gcc"],
        "linker_exelist": ["arm64ec-w64-mingw32-gcc"],
        "linker_id": "ld.lld",
    },
    "cpp": {
        "id": "clang",
        "exelist": ["arm64ec-w64-mingw32-g++"],
        "linker_exelist": ["arm64ec-w64-mingw32-g++"],
        "linker_id": "ld.lld",
    },
}
MH_DYLIB = 0x6
FORBIDDEN_PRIVATE_API_TOKENS = (
    b"MTLSetShaderCachePath",
    b"MTLGetShaderCachePath",
    b"setLogicOperationEnabled:",
    b"setLogicOperation:",
)


def _validate_thin_arm64_dylib(path: Path, label: str, *, require_signature: bool) -> None:
    if path.read_bytes()[:4] != b"\xcf\xfa\xed\xfe":
        raise HarnessError(f"{label} must be a thin little-endian Mach-O")
    slices = arm64_macho_slices(path)
    if len(slices) != 1 or slices[0].file_type != MH_DYLIB:
        raise HarnessError(f"{label} must contain exactly one ARM64 dylib slice")
    if not require_signature:
        return
    signature = subprocess.run(
        ["/usr/bin/codesign", "--verify", "--strict", "--verbose=4", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if signature.returncode != 0:
        detail = (signature.stderr or signature.stdout).strip()
        raise HarnessError(f"{label} strict code-signature verification failed: {detail}")


def _defined_external_symbols(path: Path, label: str) -> set[str]:
    result = subprocess.run(
        ["/usr/bin/nm", "-gjU", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise HarnessError(f"cannot inspect {label} exports: {(result.stderr or result.stdout).strip()}")
    symbols = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    if len(symbols) != len(set(symbols)):
        raise HarnessError(f"{label} contains duplicate external symbol records")
    return set(symbols)


def _validate_wine_bridge_provider(wine: Path) -> dict[str, Any]:
    wine_root = _regular_directory(wine, "Wine install")
    macdrv = _regular_file(
        wine_root / EXPECTED_WINE_MACDRV_PROVIDER_PATH,
        "Wine macdrv Metal bridge provider",
        within=wine_root,
    )
    registry = _regular_file(
        wine_root / EXPECTED_WINE_SURFACE_REGISTRY_PATH,
        "Wine client-surface registry provider",
        within=wine_root,
    )
    _validate_thin_arm64_dylib(macdrv, "winemac.so", require_signature=True)
    _validate_thin_arm64_dylib(registry, "win32u.so", require_signature=True)
    macdrv_symbols = _defined_external_symbols(macdrv, "winemac.so")
    registry_symbols = _defined_external_symbols(registry, "win32u.so")
    if EXPECTED_WINE_MACDRV_SYMBOL not in macdrv_symbols:
        raise HarnessError(
            f"winemac.so is missing required versioned bridge export {EXPECTED_WINE_MACDRV_SYMBOL}"
        )
    leaked = sorted(FORBIDDEN_WINE_MACDRV_EXPORTS & macdrv_symbols)
    if leaked:
        raise HarnessError("winemac.so leaks forbidden private macdrv ABI exports: " + ", ".join(leaked))
    if EXPECTED_WINE_SURFACE_REGISTRY_SYMBOL not in registry_symbols:
        raise HarnessError(
            "win32u.so is missing required client-surface registry export "
            f"{EXPECTED_WINE_SURFACE_REGISTRY_SYMBOL}"
        )
    return {
        "expectedABIVersion": "0x00010000",
        "expectedStructSize": 24,
        "validationScope": "signed-export-presence-only",
        "runtimeTableValuesValidated": False,
        "macdrv": {
            "architecture": "arm64",
            "relativePath": EXPECTED_WINE_MACDRV_PROVIDER_PATH,
            "sha256": sha256_file(macdrv),
            "size": macdrv.stat().st_size,
            "symbol": EXPECTED_WINE_MACDRV_SYMBOL,
        },
        "surfaceRegistry": {
            "architecture": "arm64",
            "relativePath": EXPECTED_WINE_SURFACE_REGISTRY_PATH,
            "sha256": sha256_file(registry),
            "size": registry.stat().st_size,
            "symbol": EXPECTED_WINE_SURFACE_REGISTRY_SYMBOL,
        },
        "forbiddenMacdrvExportsFound": [],
    }


def _regular_file(path: Path, label: str, *, within: Path | None = None) -> Path:
    try:
        resolved = path.expanduser().resolve(strict=True)
    except OSError as error:
        raise HarnessError(f"{label} is unavailable: {path}: {error}") from error
    if path.is_symlink() or not resolved.is_file():
        raise HarnessError(f"{label} must be a regular non-symlink file: {path}")
    if within is not None:
        try:
            root = within.expanduser().resolve(strict=True)
            resolved.relative_to(root)
        except (OSError, ValueError) as error:
            raise HarnessError(f"{label} escapes the Wine install root: {path}") from error
    return resolved


def _regular_directory(path: Path, label: str) -> Path:
    try:
        resolved = path.expanduser().resolve(strict=True)
    except OSError as error:
        raise HarnessError(f"{label} is unavailable: {path}: {error}") from error
    if path.is_symlink() or not resolved.is_dir():
        raise HarnessError(f"{label} must be a regular non-symlink directory: {path}")
    return resolved


D3D12_PE_PATH = "lib/wine/aarch64-windows/d3d12.dll"
D3D12CORE_PE_PATH = "lib/wine/aarch64-windows/d3d12core.dll"
# LGPL DXMT D3D12 + Agility SDK d3d12core + NVIDIA DLSS/NVAPI thin parameter-marshaling shims.
# Proprietary upscalers/helpers (libxess.dll, amd_fidelityfx_loader_dx12.dll,
# protonmac_shaderwarm.exe) are built standalone outside DXMT by
# build_proprietary_components.py and never linked into LGPL DXMT.
XESS_PE_PATH = "lib/wine/aarch64-windows/libxess.dll"
FFX_PE_PATH = "lib/wine/aarch64-windows/amd_fidelityfx_loader_dx12.dll"
NVNGX_UNDERSCORE_PE_PATH = "lib/wine/aarch64-windows/_nvngx.dll"
NVNGX_PE_PATH = "lib/wine/aarch64-windows/nvngx.dll"
NVAPI_PE_PATH = "lib/wine/aarch64-windows/nvapi64.dll"
SHADERWARM_PE_PATH = "lib/wine/aarch64-windows/protonmac_shaderwarm.exe"
D3D12_PE_PATHS = frozenset({
    D3D12_PE_PATH,
    D3D12CORE_PE_PATH,
    NVNGX_UNDERSCORE_PE_PATH,
    NVNGX_PE_PATH,
    NVAPI_PE_PATH,
})


def pe_role(relative: str) -> str:
    """Evidence role of a DXMT PE artifact: the one executable is not a DLL."""
    return "pe-exe" if relative.casefold().endswith(".exe") else "pe-dll"


def _expected_pe_paths(patch_lock: Path) -> set[str]:
    """The four D3D10/11 DLLs, plus DXMT's d3d12.dll, libxess.dll and the helper exe when the lock builds D3D12."""
    if load_json(patch_lock).get("component", {}).get("enableD3D12") is True:
        return EXPECTED_PE_PATHS | D3D12_PE_PATHS
    return set(EXPECTED_PE_PATHS)


def _canonical_build_options_sha256(path: Path) -> str:
    """Meson writes intro-buildoptions.json in no fixed order; hash it sorted."""
    options = json.loads(path.read_text(encoding="utf-8"))
    canonical = json.dumps(
        sorted(options, key=lambda option: (option.get("section", ""), option.get("name", ""))),
        sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _runtime_binary_paths(
    install: Path, expected_pe_paths: set[str] = EXPECTED_PE_PATHS, *, allow_pe32: bool = False
) -> tuple[dict[str, Path], Path]:
    found_pe: dict[str, Path] = {}
    found_so: dict[str, Path] = {}
    for current, directories, files in os.walk(install, followlinks=False):
        current_path = Path(current)
        for directory in directories:
            path = current_path / directory
            if path.is_symlink():
                raise HarnessError(f"DXMT install contains a symlink directory: {path}")
        for name in files:
            path = current_path / name
            relative = path.relative_to(install).as_posix()
            lowered = name.casefold()
            if lowered.endswith((".dll", ".exe")):
                if path.is_symlink() or not path.is_file():
                    raise HarnessError(f"DXMT PE component is not a regular file: {relative}")
                found_pe[relative] = path
            elif lowered.endswith(".so"):
                if path.is_symlink() or not path.is_file():
                    raise HarnessError(f"DXMT native component is not a regular file: {relative}")
                found_so[relative] = path
    actual_pe_paths = set(found_pe)
    if allow_pe32:
        actual_pe_paths -= EXPECTED_PE32_PATHS
    if actual_pe_paths != expected_pe_paths:
        missing = sorted(expected_pe_paths - actual_pe_paths)
        extra = sorted(actual_pe_paths - expected_pe_paths)
        detail: list[str] = []
        if missing:
            detail.append("missing " + ", ".join(missing))
        if extra:
            detail.append("unexpected " + ", ".join(extra))
        raise HarnessError(
            f"DXMT PE family must contain exactly {len(expected_pe_paths)} matched PE files ("
            + "; ".join(detail) + ")"
        )
    if set(found_so) != {EXPECTED_BRIDGE_PATH}:
        raise HarnessError(
            "DXMT native family must contain exactly "
            f"{EXPECTED_BRIDGE_PATH}; found {', '.join(sorted(found_so)) or 'none'}"
        )
    return {relative: found_pe[relative] for relative in expected_pe_paths}, found_so[EXPECTED_BRIDGE_PATH]


def _validate_architectures_and_signature(
    pe_paths: dict[str, Path],
    bridge: Path,
) -> None:
    for relative, path in sorted(pe_paths.items()):
        machine = effective_pe_machine(path)
        if machine != PE_MACHINE_ARM64EC:
            actual = "not PE" if machine is None else f"0x{machine:04x}"
            raise HarnessError(f"DXMT component {relative} is {actual}, expected ARM64EC")

    _validate_thin_arm64_dylib(bridge, "winemetal.so", require_signature=True)
    if b"protonmac_macdrv_metal_bridge_v1" not in bridge.read_bytes():
        raise HarnessError("winemetal.so does not bind the versioned ProtonMac macdrv Metal bridge v1")


def _validate_pe32_paths(install: Path) -> dict[str, Path]:
    paths: dict[str, Path] = {}
    for relative in sorted(EXPECTED_PE32_PATHS):
        path = _regular_file(install / relative, f"PE32 DXMT component {relative}", within=install)
        machine = effective_pe_machine(path)
        if machine != PE_MACHINE_I386:
            actual = "not PE" if machine is None else f"0x{machine:04x}"
            raise HarnessError(f"PE32 DXMT component {relative} is {actual}, expected i386")
        if b"Wine builtin DLL" not in path.read_bytes()[:512]:
            raise HarnessError(f"PE32 DXMT component {relative} lacks the Wine builtin marker")
        paths[relative] = path
    return paths


def _validate_wow64_table(bridge: Path) -> dict[str, Any]:
    _validate_thin_arm64_dylib(bridge, "DXMT WoW64 winemetal.so", require_signature=True)
    symbol = "__wine_unix_call_wow64_funcs"
    # nm prints the Mach-O linker prefix in addition to Wine's two leading
    # underscores. Wine uses dlsym's C spelling and expects a table, not code.
    exports = subprocess.run(
        ["/usr/bin/nm", "-gmU", str(bridge)], capture_output=True, text=True, check=False
    )
    if exports.returncode:
        raise HarnessError(f"cannot inspect DXMT WoW64 exports: {exports.stderr.strip()}")
    data_table = re.compile(
        r"^[0-9a-fA-F]+\s+\((?:__DATA(?:_CONST|_DIRTY)?|__AUTH(?:_CONST)?),[^)]+\)"
        rf"\s+external\s+_{re.escape(symbol)}$"
    )
    if sum(bool(data_table.fullmatch(line.strip())) for line in exports.stdout.splitlines()) != 1:
        raise HarnessError("DXMT winemetal.so does not export the WoW64 unix-call table as data")
    return {"relativePath": EXPECTED_BRIDGE_PATH, "sha256": sha256_file(bridge), "symbol": symbol, "strictCodeSignature": True}


def _pe_timestamp_audit(path: Path, label: str) -> dict[str, Any]:
    """Require deterministic zero timestamps in the PE and debug directories."""

    payload = path.read_bytes()
    if len(payload) < 0x40 or payload[:2] != b"MZ":
        raise HarnessError(f"{label} is not a valid PE image")
    pe_offset = struct.unpack_from("<I", payload, 0x3C)[0]
    if pe_offset > len(payload) - 24 or payload[pe_offset : pe_offset + 4] != b"PE\0\0":
        raise HarnessError(f"{label} has an invalid PE header")

    coff_offset = pe_offset + 4
    section_count = struct.unpack_from("<H", payload, coff_offset + 2)[0]
    coff_timestamp = struct.unpack_from("<I", payload, coff_offset + 4)[0]
    optional_size = struct.unpack_from("<H", payload, coff_offset + 16)[0]
    optional_offset = coff_offset + 20
    optional_end = optional_offset + optional_size
    if optional_end > len(payload):
        raise HarnessError(f"{label} has a truncated PE optional header")
    if optional_size < 2:
        raise HarnessError(f"{label} is missing its PE optional header")

    magic = struct.unpack_from("<H", payload, optional_offset)[0]
    if magic == 0x20B:
        number_of_directories_offset = 108
        directories_offset = 112
    elif magic == 0x10B:
        number_of_directories_offset = 92
        directories_offset = 96
    else:
        raise HarnessError(f"{label} has unsupported PE optional-header magic 0x{magic:04x}")
    if optional_size < number_of_directories_offset + 4:
        raise HarnessError(f"{label} has a truncated PE data-directory count")
    directory_count = struct.unpack_from(
        "<I", payload, optional_offset + number_of_directories_offset
    )[0]

    debug_timestamps: list[int] = []
    if directory_count > 6:
        debug_directory_field = optional_offset + directories_offset + 6 * 8
        if debug_directory_field + 8 > optional_end:
            raise HarnessError(f"{label} has a truncated PE debug data-directory entry")
        debug_rva, debug_size = struct.unpack_from("<II", payload, debug_directory_field)
        if (debug_rva == 0) != (debug_size == 0):
            raise HarnessError(f"{label} has an incomplete PE debug data directory")
        if debug_size:
            if debug_size % 28:
                raise HarnessError(f"{label} has a misaligned PE debug data directory")
            section_table = optional_end
            if section_count == 0 or section_table + section_count * 40 > len(payload):
                raise HarnessError(f"{label} has a truncated PE section table")
            debug_offsets: list[int] = []
            for index in range(section_count):
                section = section_table + index * 40
                virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from(
                    "<IIII", payload, section + 8
                )
                extent = max(virtual_size, raw_size)
                if extent == 0 or debug_rva < virtual_address:
                    continue
                delta = debug_rva - virtual_address
                if delta >= extent:
                    continue
                if delta + debug_size > raw_size or raw_offset + delta + debug_size > len(payload):
                    raise HarnessError(f"{label} PE debug data directory is not fully file-backed")
                debug_offsets.append(raw_offset + delta)
            if len(debug_offsets) != 1:
                raise HarnessError(
                    f"{label} PE debug data directory must map to exactly one section"
                )
            debug_offset = debug_offsets[0]
            for entry_offset in range(debug_offset, debug_offset + debug_size, 28):
                debug_timestamps.append(struct.unpack_from("<I", payload, entry_offset + 4)[0])

    if coff_timestamp != 0 or any(debug_timestamps):
        raise HarnessError(
            f"{label} violates the {EXPECTED_PE_TIMESTAMP_POLICY} policy: "
            f"COFF={coff_timestamp}, debug={debug_timestamps!r}"
        )
    return {
        "coffHeader": coff_timestamp,
        "debugDirectory": debug_timestamps,
        "policy": EXPECTED_PE_TIMESTAMP_POLICY,
    }


def _validate_native_bridge_normalization(
    bridge: Path,
    evidence_path: Path,
    materialized_dxmt: Path,
    meson_build: Path,
) -> dict[str, Any]:
    evidence_file = _regular_file(evidence_path, "DXMT native-bridge normalization evidence")
    evidence = load_json(evidence_file)
    if evidence.get("schemaVersion") != 1 or evidence.get("kind") != EXPECTED_NATIVE_NORMALIZATION_KIND:
        raise HarnessError("DXMT native-bridge normalization evidence has an invalid identity")
    if evidence.get("relativePath") != EXPECTED_BRIDGE_PATH:
        raise HarnessError("DXMT native-bridge normalization evidence has an invalid path")

    current_sha256 = sha256_file(bridge)
    current_size = bridge.stat().st_size
    pre = evidence.get("preNormalization")
    post = evidence.get("postNormalization")
    normalization = evidence.get("normalization")
    if not all(isinstance(value, dict) for value in (pre, post, normalization)):
        raise HarnessError("DXMT native-bridge normalization evidence is incomplete")
    assert isinstance(pre, dict) and isinstance(post, dict) and isinstance(normalization, dict)
    if not re.fullmatch(r"[0-9a-f]{64}", str(pre.get("sha256", ""))):
        raise HarnessError("DXMT native-bridge pre-normalization hash is invalid")
    if not isinstance(pre.get("size"), int) or pre["size"] <= 0:
        raise HarnessError("DXMT native-bridge pre-normalization size is invalid")
    if post != {"sha256": current_sha256, "size": current_size}:
        raise HarnessError("DXMT native-bridge normalization evidence does not bind the artifact")
    if (
        normalization.get("algorithm") != UUID_NORMALIZATION
        or normalization.get("postNormalizationSha256") != current_sha256
    ):
        raise HarnessError("DXMT native-bridge UUID-normalization contract is invalid")

    payload, uuid_offset, signature_offset, signature_size = _macho_uuid_layout(bridge)
    digest_input = bytearray(payload)
    digest_input[uuid_offset : uuid_offset + 16] = b"\0" * 16
    digest_input[signature_offset : signature_offset + signature_size] = b"\0" * signature_size
    expected_uuid = bytearray(hashlib.sha256(digest_input).digest()[:16])
    expected_uuid[6] = (expected_uuid[6] & 0x0F) | 0x50
    expected_uuid[8] = (expected_uuid[8] & 0x3F) | 0x80
    actual_uuid = payload[uuid_offset : uuid_offset + 16]
    expected_formatted = _format_uuid(bytes(expected_uuid))
    actual_formatted = _format_uuid(actual_uuid)
    uuid_pattern = r"[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}"
    if (
        actual_uuid != expected_uuid
        or normalization.get("normalizedUUID") != expected_formatted
        or not re.fullmatch(uuid_pattern, str(normalization.get("originalUUID", "")))
        or actual_formatted != expected_formatted
    ):
        raise HarnessError("DXMT native bridge does not retain its content-derived LC_UUID")

    signature = normalization.get("signature")
    if not isinstance(signature, dict) or signature.get("kind") != "adhoc" or signature.get("timestamp") is not False:
        raise HarnessError("DXMT native-bridge normalization signature contract is invalid")
    description = subprocess.run(
        ["/usr/bin/codesign", "-d", "--verbose=4", str(bridge)],
        capture_output=True,
        text=True,
        check=False,
    )
    details = description.stderr or description.stdout
    cdhash = re.search(r"^CDHash=([0-9a-f]+)$", details, re.MULTILINE)
    if (
        description.returncode != 0
        or "Signature=adhoc" not in details
        or cdhash is None
        or signature.get("cdhash") != cdhash.group(1)
    ):
        raise HarnessError("DXMT native-bridge normalization does not bind its current signature")

    forbidden_paths = {
        "materializedDXMT": str(materialized_dxmt).encode("utf-8"),
        "mesonBuild": str(meson_build).encode("utf-8"),
    }
    leaked = sorted(name for name, value in forbidden_paths.items() if value in payload)
    if leaked:
        raise HarnessError(
            "DXMT native bridge contains build-root-dependent paths: " + ", ".join(leaked)
        )
    return {
        "algorithm": UUID_NORMALIZATION,
        "evidenceSha256": sha256_file(evidence_file),
        "normalizedUUID": actual_formatted,
        "pathLeakAudit": {"forbiddenPathsFound": []},
        "signature": signature,
    }


def _meson_options(
    meson_build: Path,
    native_llvm_prefix: Path,
    wine_install: Path,
    *,
    enable_d3d12: bool = True,
) -> tuple[Path, dict[str, Any]]:
    options_path = _regular_file(
        meson_build / "meson-info/intro-buildoptions.json",
        "Meson build options",
    )
    try:
        entries = json.loads(options_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise HarnessError(f"cannot read Meson build options: {error}") from error
    if not isinstance(entries, list):
        raise HarnessError("Meson build options must contain an array")
    values: dict[str, Any] = {}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            raise HarnessError("Meson build options contain a malformed entry")
        name = entry["name"]
        if name in values:
            raise HarnessError(f"Meson build option is duplicated: {name}")
        values[name] = entry.get("value")

    for name in ("c_args", "cpp_args", "build.c_args", "build.cpp_args"):
        if values.get(name) != EXPECTED_MESON_ARGUMENTS:
            raise HarnessError(
                f"Meson {name} must equal {EXPECTED_MESON_ARGUMENTS!r}, got {values.get(name)!r}"
            )
    for name in ("c_link_args", "cpp_link_args"):
        if values.get(name) != EXPECTED_HOST_LINK_ARGUMENTS:
            raise HarnessError(
                f"Meson {name} must equal {EXPECTED_HOST_LINK_ARGUMENTS!r}, "
                f"got {values.get(name)!r}"
            )
    for name in ("build.c_link_args", "build.cpp_link_args"):
        actual = values.get(name)
        # The reproducibility flags are mandatory and must come first.  A native
        # LLVM built with zstd (e.g. Homebrew llvm@15) leaves undefined _ZSTD_*
        # symbols in libLLVMSupport.a while `llvm-config --system-libs` reports
        # nothing, so build.sh appends exactly `-L<prefix>/lib -lzstd`.  Permit
        # that one suffix and nothing else -- it adds a system library, not a
        # code-generation or timestamp option, so reproducibility is unaffected.
        if not valid_native_link_arguments(actual):
            raise HarnessError(
                f"Meson {name} must equal {EXPECTED_NATIVE_LINK_ARGUMENTS!r} "
                f"(optionally followed by the SDK libunwind.tbd and the locked libzstd.a), "
                f"got {actual!r}"
            )
    for name, expected in expected_meson_options(enable_d3d12=enable_d3d12).items():
        if values.get(name) != expected:
            raise HarnessError(
                f"Meson {name} must equal {expected!r}, got {values.get(name)!r}"
            )
    expected_native = str(native_llvm_prefix)
    actual_native = values.get("native_llvm_path")
    if not isinstance(actual_native, str) or str(Path(actual_native).expanduser().resolve()) != expected_native:
        raise HarnessError(
            f"Meson native_llvm_path does not match the pinned prefix: {actual_native!r}"
        )
    expected_wine = str(wine_install)
    actual_wine = values.get("wine_install_path")
    if not isinstance(actual_wine, str) or str(Path(actual_wine).expanduser().resolve()) != expected_wine:
        raise HarnessError(
            f"Meson wine_install_path does not match the selected Wine install: {actual_wine!r}"
        )
    locked = {
        "c_args": values["c_args"],
        "cpp_args": values["cpp_args"],
        "build.c_args": values["build.c_args"],
        "build.cpp_args": values["build.cpp_args"],
        "c_link_args": values["c_link_args"],
        "cpp_link_args": values["cpp_link_args"],
        "build.c_link_args": values["build.c_link_args"],
        "build.cpp_link_args": values["build.cpp_link_args"],
        "buildtype": values["buildtype"],
        "debug": values["debug"],
        "optimization": values["optimization"],
        "enable_tests": values["enable_tests"],
        "enable_nvapi": values["enable_nvapi"],
        "enable_nvngx": values["enable_nvngx"],
        "native_llvm_path": actual_native,
        "wine_install_path": actual_wine,
        "wine_builtin_dll": values["wine_builtin_dll"],
    }
    return options_path, locked


def _meson_buildsystem_files(
    meson_build: Path,
    materialized_dxmt: Path,
) -> tuple[Path, list[str]]:
    introspection = _regular_file(
        meson_build / "meson-info/intro-buildsystem_files.json",
        "Meson build-system source list",
    )
    try:
        entries = json.loads(introspection.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise HarnessError(f"cannot read Meson build-system source list: {error}") from error
    if not isinstance(entries, list) or not entries:
        raise HarnessError("Meson build-system source list must be a non-empty array")
    relative_entries: list[str] = []
    seen: set[str] = set()
    for index, value in enumerate(entries):
        if not isinstance(value, str) or not value:
            raise HarnessError(f"Meson build-system source entry {index} is invalid")
        original = Path(value).expanduser()
        path = _regular_file(original, f"Meson build-system source entry {index}")
        try:
            relative = path.relative_to(materialized_dxmt).as_posix()
        except ValueError as error:
            raise HarnessError(
                f"Meson build-system source escapes the materialized DXMT tree: {value}"
            ) from error
        if relative in seen:
            raise HarnessError(f"Meson build-system source is duplicated: {relative}")
        seen.add(relative)
        relative_entries.append(relative)
    if "meson.build" not in seen:
        raise HarnessError("Meson build-system source list does not contain the DXMT root meson.build")
    return introspection, relative_entries


def _meson_host_compilers(meson_build: Path) -> tuple[Path, dict[str, Any]]:
    introspection = _regular_file(
        meson_build / "meson-info/intro-compilers.json",
        "Meson compiler description",
    )
    try:
        document = json.loads(introspection.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise HarnessError(f"cannot read Meson compiler description: {error}") from error
    if not isinstance(document, dict) or not isinstance(document.get("host"), dict):
        raise HarnessError("Meson compiler description is missing the host compiler set")
    host = document["host"]
    locked: dict[str, Any] = {}
    for language, expected in EXPECTED_HOST_COMPILERS.items():
        compiler = host.get(language)
        if not isinstance(compiler, dict):
            raise HarnessError(f"Meson host {language} compiler is missing")
        for name, expected_value in expected.items():
            if compiler.get(name) != expected_value:
                raise HarnessError(
                    f"Meson host {language} compiler {name} must equal "
                    f"{expected_value!r}, got {compiler.get(name)!r}"
                )
        locked[language] = {
            **expected,
            "version": compiler.get("version"),
            "full_version": compiler.get("full_version"),
        }
    return introspection, locked


def _native_linker_identity() -> dict[str, str]:
    xcrun = subprocess.run(
        ["/usr/bin/xcrun", "-f", "ld"],
        capture_output=True,
        text=True,
        check=False,
    )
    if xcrun.returncode != 0:
        raise HarnessError(f"cannot locate Apple's native linker: {(xcrun.stderr or xcrun.stdout).strip()}")
    linker = _regular_file(Path(xcrun.stdout.strip()), "Apple native linker")
    version = subprocess.run(
        [str(linker), "-v"], capture_output=True, text=True, check=False
    )
    version_lines = (version.stderr or version.stdout).splitlines()
    if len(version_lines) < 2:
        raise HarnessError("cannot read Apple's native linker identity")
    # Xcode 26's linker reports a dotted project version (e.g. "ld-1266.8");
    # earlier Command Line Tools builds reported a bare integer ("ld-1266").
    project = re.fullmatch(
        r"@\(#\)PROGRAM:ld PROJECT:(ld-[0-9]+(?:\.[0-9]+)*)", version_lines[0]
    )
    build = re.fullmatch(r"BUILD (.+)", version_lines[1])
    xcode = subprocess.run(
        ["/usr/bin/xcodebuild", "-version"], capture_output=True, text=True, check=False
    )
    xcode_lines = xcode.stdout.splitlines()
    sdk = subprocess.run(
        ["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-version"],
        capture_output=True,
        text=True,
        check=False,
    )
    if (
        project is None
        or build is None
        or xcode.returncode != 0
        or len(xcode_lines) != 2
        or not xcode_lines[0].startswith("Xcode ")
        or not xcode_lines[1].startswith("Build version ")
        or sdk.returncode != 0
    ):
        raise HarnessError("Apple native linker/Xcode identity is malformed")
    identity = {
        "project": project.group(1),
        "build": build.group(1),
        "sha256": sha256_file(linker),
        "xcodeVersion": xcode_lines[0].removeprefix("Xcode "),
        "xcodeBuild": xcode_lines[1].removeprefix("Build version "),
        "sdkVersion": sdk.stdout.strip(),
    }
    expected = EXPECTED_BUILD_CONTRACT["nativeLinkerIdentity"]
    if identity != expected:
        raise HarnessError(
            f"Apple native linker identity does not match the DXMT lock: {identity!r}"
        )
    return identity


def _validate_patch_evidence(
    patch_evidence: Path,
    patch_lock: Path,
    materialized_dxmt: Path,
) -> tuple[dict[str, Any], str, str, int]:
    lock_document = load_json(patch_lock)
    lock_errors = validate_dxmt_patch_series(lock_document, ROOT)
    if lock_errors:
        raise HarnessError("invalid repository DXMT patch lock: " + "; ".join(lock_errors))
    lock_sha256 = sha256_file(patch_lock)
    evidence = load_json(patch_evidence)
    expected_component = lock_document["component"]
    expected_fields = {
        "schemaVersion": 1,
        "kind": "protonmac-dxmt-patch-series",
        "seriesID": EXPECTED_SERIES_ID,
        "stage": "graphics-spike",
        "deployable": False,
        "patchSeriesLockSha256": lock_sha256,
        "sourceLockSha256": lock_document["sourceLock"]["sha256"],
        "buildContract": EXPECTED_BUILD_CONTRACT,
    }
    for name, expected in expected_fields.items():
        if evidence.get(name) != expected:
            raise HarnessError(f"AppliedDXMTPatchSeries {name} does not match its lock")
    component = evidence.get("component")
    if not isinstance(component, dict):
        raise HarnessError("AppliedDXMTPatchSeries component is missing")
    if component.get("name") != "dxmt" or component.get("baseCommit") != expected_component["baseCommit"]:
        raise HarnessError("AppliedDXMTPatchSeries component identity does not match its lock")
    if component.get("patches") != expected_component["patches"]:
        raise HarnessError("AppliedDXMTPatchSeries patch list does not match its lock")
    tree_sha256, tree_entry_count = _tree_manifest(materialized_dxmt)
    if component.get("treeSha256") != tree_sha256 or component.get("treeEntryCount") != tree_entry_count:
        raise HarnessError("materialized DXMT tree no longer matches AppliedDXMTPatchSeries")
    return evidence, lock_sha256, tree_sha256, tree_entry_count


def _audit_private_api_tokens(paths: list[Path]) -> None:
    for path in paths:
        payload = path.read_bytes()
        for token in FORBIDDEN_PRIVATE_API_TOKENS:
            if token in payload:
                raise HarnessError(
                    f"DXMT artifact {path.name} contains forbidden private Metal API token "
                    f"{token.decode('ascii')}"
                )


def _write_read_only_exclusive(document: dict[str, Any], output: Path) -> None:
    output = output.expanduser().resolve()
    if not output.parent.is_dir() or output.parent.is_symlink():
        raise HarnessError(f"DXMT build evidence parent must be a regular directory: {output.parent}")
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
        raise HarnessError(f"refusing to overwrite DXMT build evidence: {output}") from error
    except OSError as error:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
            descriptor = None
        output.unlink(missing_ok=True)
        raise HarnessError(f"cannot publish DXMT build evidence {output}: {error}") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def validate_dxmt_build(
    *,
    dxmt_install: Path,
    meson_build: Path,
    materialized_dxmt: Path,
    patch_evidence: Path,
    patch_lock: Path,
    native_llvm_prefix: Path,
    wine_install: Path,
    native_bridge_normalization: Path,
    pe32_meson_build: Path | None = None,
    wine_selector_evidence: Path | None = None,
    output: Path | None = None,
) -> dict[str, Any]:
    install = _regular_directory(dxmt_install, "DXMT install")
    meson = _regular_directory(meson_build, "DXMT Meson build")
    materialized = _regular_directory(materialized_dxmt, "materialized DXMT source")
    patch_evidence = _regular_file(patch_evidence, "AppliedDXMTPatchSeries")
    patch_lock = _regular_file(patch_lock, "DXMT patch lock")
    native_llvm = _regular_directory(native_llvm_prefix, "native LLVM prefix")
    wine = _regular_directory(wine_install, "Wine install")

    pe_paths, bridge = _runtime_binary_paths(
        install, _expected_pe_paths(patch_lock), allow_pe32=pe32_meson_build is not None
    )
    pe32_paths = _validate_pe32_paths(install) if pe32_meson_build is not None else {}
    _validate_architectures_and_signature(pe_paths, bridge)
    native_normalization = _validate_native_bridge_normalization(
        bridge,
        native_bridge_normalization,
        materialized,
        meson,
    )
    wine_provider = _validate_wine_bridge_provider(wine)
    wow64_table = _validate_wow64_table(bridge) if pe32_meson_build is not None else None
    enable_d3d12 = load_json(patch_lock).get("component", {}).get("enableD3D12") is True
    options_path, locked_options = _meson_options(
        meson, native_llvm, wine, enable_d3d12=enable_d3d12
    )
    buildsystem_path, buildsystem_files = _meson_buildsystem_files(meson, materialized)
    compilers_path, host_compilers = _meson_host_compilers(meson)
    native_linker = _native_linker_identity()
    _, lock_sha256, tree_sha256, tree_entry_count = _validate_patch_evidence(
        patch_evidence,
        patch_lock,
        materialized,
    )
    all_artifact_paths = [pe_paths[path] for path in sorted(pe_paths)] + [bridge] + [pe32_paths[path] for path in sorted(pe32_paths)]
    _audit_private_api_tokens(all_artifact_paths)

    artifacts: list[dict[str, Any]] = []
    pe_timestamps: dict[str, dict[str, Any]] = {}
    for relative in sorted(pe_paths):
        path = pe_paths[relative]
        pe_timestamps[relative] = _pe_timestamp_audit(path, relative)
        artifacts.append(
            {
                "architecture": "arm64ec",
                "relativePath": relative,
                "role": pe_role(relative),
                "sha256": sha256_file(path),
                "size": path.stat().st_size,
            }
        )
    artifacts.append(
        {
            "architecture": "arm64",
            "relativePath": EXPECTED_BRIDGE_PATH,
            "role": "native-bridge",
            "sha256": sha256_file(bridge),
            "size": bridge.stat().st_size,
            "strictCodeSignature": True,
        }
    )
    pe32_evidence = None
    if pe32_meson_build is not None:
        if wine_selector_evidence is None:
            raise HarnessError("PE32 DXMT requires materialized Wine selector evidence")
        selector = load_json(_regular_file(wine_selector_evidence, "Wine selector evidence"))
        selector_patch = active_pe32_selector(selector)
        if selector_patch is None:
            raise HarnessError("Wine selector evidence lacks the PE32 selector patch")
        pe32_build = _regular_directory(pe32_meson_build, "PE32 DXMT Meson build")
        options = _regular_file(pe32_build / "meson-info/intro-buildoptions.json", "PE32 Meson build options")
        values = {entry.get("name"): entry.get("value") for entry in json.loads(options.read_text(encoding="utf-8")) if isinstance(entry, dict)}
        for name, expected in {"wine_builtin_dll": True, "enable_d3d12": False, "enable_nvapi": False, "enable_nvngx": False}.items():
            if values.get(name) != expected:
                raise HarnessError(f"PE32 Meson {name} must equal {expected!r}")
        compilers = load_json(_regular_file(pe32_build / "meson-info/intro-compilers.json", "PE32 Meson compilers"))
        pe32_host_compilers = compilers.get("host")
        if not isinstance(pe32_host_compilers, dict):
            raise HarnessError("PE32 Meson host compiler description is malformed")
        for language in ("c", "cpp"):
            compiler = pe32_host_compilers.get(language)
            if not isinstance(compiler, dict) or (compiler.get("id") != "clang" or compiler.get("exelist") != [f"i686-w64-mingw32-{'gcc' if language == 'c' else 'g++'}"]):
                raise HarnessError(f"PE32 Meson {language} compiler must be the i686 llvm-mingw cross compiler")
        for relative in sorted(pe32_paths):
            path = pe32_paths[relative]
            artifacts.append({"architecture": "i386", "relativePath": relative, "role": "pe-dll", "sha256": sha256_file(path), "size": path.stat().st_size})
            pe_timestamps[relative] = _pe_timestamp_audit(path, relative)
        pe32_evidence = {"relativePaths": sorted(pe32_paths), "mesonBuildOptionsSha256": _canonical_build_options_sha256(options), "wineSelectorEvidenceSha256": sha256_file(wine_selector_evidence), "wineSelectorPatch": selector_patch}
    canonical_artifacts = json.dumps(
        artifacts,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    evidence = {
        "schemaVersion": 1,
        "kind": "protonmac-dxmt-build-evidence",
        "seriesID": EXPECTED_SERIES_ID,
        "buildContract": EXPECTED_BUILD_CONTRACT,
        "inputs": {
            "appliedDXMTPatchSeriesSha256": sha256_file(patch_evidence),
            "dxmtPatchSeriesLockSha256": lock_sha256,
            "materializedDXMTTreeEntryCount": tree_entry_count,
            "materializedDXMTTreeSha256": tree_sha256,
            "wineMacdrvProviderSha256": wine_provider["macdrv"]["sha256"],
            "wineSurfaceRegistrySha256": wine_provider["surfaceRegistry"]["sha256"],
            "nativeBridgeNormalizationSha256": native_normalization["evidenceSha256"],
        },
        "wineProvider": wine_provider,
        "meson": {
            "buildOptionsSha256": _canonical_build_options_sha256(options_path),
            "buildSystemFiles": buildsystem_files,
            "buildSystemFilesSha256": sha256_file(buildsystem_path),
            "hostCompilers": host_compilers,
            "hostCompilersSha256": sha256_file(compilers_path),
            "nativeLinker": native_linker,
            "lockedOptions": locked_options,
        },
        "publicAPIAudit": {
            "forbiddenTokens": [token.decode("ascii") for token in FORBIDDEN_PRIVATE_API_TOKENS],
            "privateTokensFound": [],
        },
        "reproducibility": {
            "peTimestampPolicy": EXPECTED_PE_TIMESTAMP_POLICY,
            "requiredHostLinkArguments": EXPECTED_HOST_LINK_ARGUMENTS,
            "requiredNativeLinkArguments": EXPECTED_NATIVE_LINK_ARGUMENTS,
            "peTimestamps": pe_timestamps,
            "nativeBridge": native_normalization,
        },
        "artifacts": artifacts,
        "artifactSetSha256": hashlib.sha256(canonical_artifacts).hexdigest(),
    }
    if pe32_evidence is not None:
        pe32_evidence["dxmtWow64Table"] = wow64_table
        evidence["optionalPE32"] = pe32_evidence
    if output is not None:
        _write_read_only_exclusive(evidence, output)
    return evidence


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate one isolated public-API DXMT build.")
    parser.add_argument("--dxmt-install", type=Path, required=True)
    parser.add_argument("--meson-build", type=Path, required=True)
    parser.add_argument("--materialized-dxmt", type=Path, required=True)
    parser.add_argument("--patch-evidence", type=Path, required=True)
    parser.add_argument("--patch-lock", type=Path, default=DEFAULT_PATCH_LOCK)
    parser.add_argument("--native-llvm-prefix", type=Path, required=True)
    parser.add_argument("--wine-install", type=Path, required=True)
    parser.add_argument("--native-bridge-normalization", type=Path, required=True)
    parser.add_argument("--pe32-meson-build", type=Path)
    parser.add_argument("--wine-selector-evidence", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        evidence = validate_dxmt_build(
            dxmt_install=args.dxmt_install,
            meson_build=args.meson_build,
            materialized_dxmt=args.materialized_dxmt,
            patch_evidence=args.patch_evidence,
            patch_lock=args.patch_lock,
            native_llvm_prefix=args.native_llvm_prefix,
            wine_install=args.wine_install,
            native_bridge_normalization=args.native_bridge_normalization,
            pe32_meson_build=args.pe32_meson_build,
            wine_selector_evidence=args.wine_selector_evidence,
            output=args.output,
        )
        print(json.dumps(evidence, indent=2, sort_keys=True))
        return 0
    except HarnessError as error:
        parser.error(str(error))


if __name__ == "__main__":
    raise SystemExit(main())
