#!/usr/bin/env python3
"""Shared, dependency-free validation for the ARM64EC/FEX spike.

Nothing in this module installs or modifies a runtime.  The only process it
can launch is an explicit command passed to :func:`monitor_command`; that
command is placed in a new process group so a timeout cannot affect unrelated
processes.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import plistlib
import re
import signal
import struct
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping
from native4k_manifest import parse_native4k_declaration, Native4KDeclarationError

COMMON_RUNTIME_FIELDS: dict[str, Any] = {
    "runtimeFamily": "arm64ec-fex",
    "hostArchitecture": "arm64",
    "requiresRosetta": False,
}

HOST_BASELINE_CAPABILITIES: dict[str, Any] = {
    **COMMON_RUNTIME_FIELDS,
    "artifactStage": "host-baseline",
    "launchable": False,
    "guestArchitectures": [],
    "windowsABI": "arm64ec",
    "cpuTranslator": "none",
    "guestAddressModel": "direct",
}

LAUNCHABLE_CAPABILITIES: dict[str, Any] = {
    **COMMON_RUNTIME_FIELDS,
    "launchable": True,
    "guestArchitectures": ["x86_64"],
    "windowsABI": "arm64ec",
    "cpuTranslator": "fex",
    "guestAddressModel": "translated",
}

WOW64_LAUNCHABLE_CAPABILITIES: dict[str, Any] = {
    **LAUNCHABLE_CAPABILITIES,
    "guestArchitectures": ["x86", "x86_64"],
    "windowsSteamSupport": "experimental-fex",
}

KNOWN_RUNTIME_COMPATIBILITY_PROFILES = {"steam-games-v1"}
KNOWN_STEAM_CHILD_LAUNCH_POLICY_SCHEMAS = {1}
# Stable loader identity (Wine 0671): a capability main in GameLauncher's loader
# store serves the runtime named by PROTONMAC_LOADER_RUNTIME_ROOT.
KNOWN_STABLE_LOADER_SCHEMAS = {1}
KNOWN_FRAME_GENERATION_SCHEMAS = {1, 2}
# Per-game render mode (Wine 0673): a process whose executable has
# AppDefaults/<exe>/X11 Driver "RenderMode"="<w>x<h>" sees that size as the display's.
KNOWN_GAME_RENDER_MODE_SCHEMAS = {1}
# Shader pre-build (DXMT 0083 + converter shader list): winemetal records what a game compiles and
# lib/wine/aarch64-windows/protonmac_shaderwarm.exe rebuilds it before the game starts.
KNOWN_SHADER_PREBUILD_SCHEMAS = {1, 2}
SHADER_PREBUILD_HELPER_RELATIVE_PATH = Path("lib/wine/aarch64-windows/protonmac_shaderwarm.exe")

EXPECTED_DXMT_ARCHITECTURES = {
    "dxmt": {
        "peArchitecture": "arm64ec",
        "nativeBridgeArchitecture": "arm64",
    }
}

REQUIRED_SOURCES = {"wine", "fex", "dxmt", "llvm-mingw", "llvm-project"}
DXMT_BUNDLE_RELATIVE_PATH = Path("lib/protonmac/renderers/dxmt")
DXMT_DEFAULT_PE_RELATIVE_PATH = Path("lib/wine/aarch64-windows")
DXMT_DEFAULT_UNIX_RELATIVE_PATH = Path("lib/wine/aarch64-unix")
DXMT_COMPONENT_LAYOUT = {
    "d3d10core.dll": ("pe-dll", "wine/aarch64-windows/d3d10core.dll"),
    "d3d11.dll": ("pe-dll", "wine/aarch64-windows/d3d11.dll"),
    "dxgi.dll": ("pe-dll", "wine/aarch64-windows/dxgi.dll"),
    "winemetal.dll": ("pe-dll", "wine/aarch64-windows/winemetal.dll"),
    "winemetal.so": ("native-bridge", "wine/aarch64-unix/winemetal.so"),
    # Optional proprietary native sidecars dlopened by winemetal.so from its own directory.
    # LGPL DXMT validates and runs cleanly with all three absent.
    "libdxmt_dxil.dylib": ("native-converter", "wine/aarch64-unix/libdxmt_dxil.dylib"),
    "libprotonmac_framegen.dylib": ("support", "wine/aarch64-unix/libprotonmac_framegen.dylib"),
    "libprotonmac_telemetry.dylib": ("support", "wine/aarch64-unix/libprotonmac_telemetry.dylib"),
}
REQUIRED_DXMT_PE_NAMES = {
    name for name, (role, _) in DXMT_COMPONENT_LAYOUT.items() if role == "pe-dll"
}
DXMT_OPTIONAL_COMPONENTS = {
    "libdxmt_dxil.dylib",
    "libprotonmac_framegen.dylib",
    "libprotonmac_telemetry.dylib",
}
DXMT_DEFAULT_UNIX_NAMES = {f"{name}.so" for name in REQUIRED_DXMT_PE_NAMES} | {
    "winemetal.so"
} | DXMT_OPTIONAL_COMPONENTS
DXMT_PROVENANCE_PAIRS = (
    ("dxmtPatchEvidenceFile", "dxmtPatchEvidenceSha256"),
    ("dxmtPatchLockFile", "dxmtPatchLockSha256"),
    ("dxmtBuildEvidenceFile", "dxmtBuildEvidenceSha256"),
    ("dxmtSigningEvidenceFile", "dxmtSigningEvidenceSha256"),
)
WINE_INCREMENTAL_PROVENANCE_PAIR = (
    "wineIncrementalEvidenceFile",
    "wineIncrementalEvidenceSha256",
)
NATIVE_DEPENDENCY_PROVENANCE_PAIRS = (
    ("nativeDependencyLockFile", "nativeDependencyLockSha256"),
    ("nativeDependencyEvidenceFile", "nativeDependencyEvidenceSha256"),
)
NATIVE_DEPENDENCY_LIBRARY_RELATIVE_PATH = "lib/wine/aarch64-unix"
NATIVE_DEPENDENCY_LOCK_RELATIVE_PATH = (
    "share/protonmac/wine-build-dependencies/"
    "ProtonMacWineBuildDependencies.lock.json"
)
NATIVE_DEPENDENCY_EVIDENCE_RELATIVE_PATH = (
    "share/protonmac/wine-build-dependencies/WineBuildDependencyEvidence.json"
)
# macOS SDK the bundled native dependency/TLS dylibs are built against.
# Kept in step with Config/arm64ec-fex/ProtonMacWine{Build,TLS}Dependencies.lock.json.
NATIVE_DEPENDENCY_SDK_VERSION = "26.5"
NATIVE_DEPENDENCY_SDK_MACOS = tuple(int(p) for p in NATIVE_DEPENDENCY_SDK_VERSION.split(".")) + (0,)
NATIVE_DEPENDENCY_LOCK_SHA256 = (
    "5cefe57fcbf1e264ebd842b933a3d1653565b45eb6e7c776bfb7ae17215d7b30"
)
NATIVE_DEPENDENCY_COMPONENTS: dict[str, dict[str, Any]] = {
    "libfreetype.6.dylib": {
        "name": "libfreetype.6.dylib",
        "relativePath": "lib/wine/aarch64-unix/libfreetype.6.dylib",
        "architecture": "arm64",
        "sha256": "1eb9f6422a432fb4cfeb60ae34532a56c06332faca95babe1e1471c629392892",
        "installName": "@loader_path/libfreetype.6.dylib",
        "dependencies": [
            "/usr/lib/libSystem.B.dylib",
            "/usr/lib/libbz2.1.0.dylib",
            "/usr/lib/libz.1.dylib",
            "@loader_path/libpng16.16.dylib",
        ],
    },
    "libpng16.16.dylib": {
        "name": "libpng16.16.dylib",
        "relativePath": "lib/wine/aarch64-unix/libpng16.16.dylib",
        "architecture": "arm64",
        "sha256": "2ce1e07d6defd32340e426823e8c3cb18a6364845184c995258a48841a7240b1",
        "installName": "@loader_path/libpng16.16.dylib",
        "dependencies": [
            "/usr/lib/libSystem.B.dylib",
            "/usr/lib/libz.1.dylib",
        ],
    },
}
NATIVE_TLS_PROVENANCE_PAIRS = (
    ("nativeTLSLockFile", "nativeTLSLockSha256"),
    ("nativeTLSEvidenceFile", "nativeTLSEvidenceSha256"),
)
NATIVE_TLS_LIBRARY_RELATIVE_PATH = "lib/wine/aarch64-unix"
NATIVE_TLS_LOCK_RELATIVE_PATH = (
    "share/protonmac/wine-tls-dependencies/"
    "ProtonMacWineTLSDependencies.lock.json"
)
NATIVE_TLS_EVIDENCE_RELATIVE_PATH = (
    "share/protonmac/wine-tls-dependencies/WineTLSDependencyEvidence.json"
)
NATIVE_TLS_LOCK_SHA256 = "ec6a9340ccd219274c19c6031811b29ff86cf346badb4afd8e9d60b4cba2c3bf"
NATIVE_TLS_SIGNATURES = {
    "gmp": ("gmp-6.3.0.tar.xz.sig", "94def8c1a731854de684689126046ec93589147abd4cd0025f12d741d323aa82"),
    "gnutls": ("gnutls-3.8.13.tar.xz.sig", "fbe8e5a702febffba6df45bbcfc0e6f46300e68fb380b0757f3ad0c3544abada"),
    "libidn2": ("libidn2-2.3.8.tar.gz.sig", "268ad6787ed902fba2154bcd64347269af6c4298bdeed8d7db59df7b65fd31f2"),
    "libtasn1": ("libtasn1-4.21.0.tar.gz.sig", "a81037649b953c9ecb2e8f8fa24cb5c79456fd9af31499d6b753fa6569656807"),
    "libunistring": ("libunistring-1.4.2.tar.gz.sig", "bda305fea27509f6a9a340c56dfd7e572c565ab3c5075519adddb2fbe55ff1f4"),
    "nettle": ("nettle-4.0.tar.gz.sig", "b617851da180b7a7ee8cdb34e4a9269eaa9ba3c3cfc69a64d0cbcfd0ae42a4d5"),
}
# This is deliberately embedded rather than derived from the candidate's lock:
# the candidate lock is evidence to verify, not an authority the candidate trusts.
NATIVE_TLS_COMPONENTS: dict[str, dict[str, Any]] = {
    "libgmp.10.dylib": {"name":"libgmp.10.dylib","relativePath":"lib/wine/aarch64-unix/libgmp.10.dylib","architecture":"arm64","sha256":"e65f106aa76bf78a250857670550a4944463ace5a9b0b450120c5799947b951f","installName":"@loader_path/libgmp.10.dylib","dependencies":["/usr/lib/libSystem.B.dylib"],"normalizedUUID":"61C47812-7CF1-5F6F-870C-61C7BF76DE08"},
    "libgnutls.30.dylib": {"name":"libgnutls.30.dylib","relativePath":"lib/wine/aarch64-unix/libgnutls.30.dylib","architecture":"arm64","sha256":"5c26da61f71dfd43edf8244336aeafc8ba86b799459ee7573e12923edcc10ab4","installName":"@loader_path/libgnutls.30.dylib","dependencies":["/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation","/System/Library/Frameworks/Security.framework/Versions/A/Security","/usr/lib/libSystem.B.dylib","/usr/lib/libz.1.dylib","@loader_path/libgmp.10.dylib","@loader_path/libhogweed.7.dylib","@loader_path/libidn2.0.dylib","@loader_path/libnettle.9.dylib","@loader_path/libtasn1.6.dylib","@loader_path/libunistring.5.dylib"],"normalizedUUID":"2ABE24E0-AD0A-5017-A853-75B9FF87E9BD"},
    "libhogweed.7.dylib": {"name":"libhogweed.7.dylib","relativePath":"lib/wine/aarch64-unix/libhogweed.7.dylib","architecture":"arm64","sha256":"3a7634192e018536e2981392a28647ea6c4ff7679fabe5e4b615d6af1d2091ab","installName":"@loader_path/libhogweed.7.dylib","dependencies":["/usr/lib/libSystem.B.dylib","@loader_path/libgmp.10.dylib","@loader_path/libnettle.9.dylib"],"normalizedUUID":"BF9BBE66-ECDD-5C12-B482-AAA103CA1EA0"},
    "libidn2.0.dylib": {"name":"libidn2.0.dylib","relativePath":"lib/wine/aarch64-unix/libidn2.0.dylib","architecture":"arm64","sha256":"fce9ecca7d3c6b72d0c26595cfbb5d71245319c143e8a5f8b49a242c98d99de8","installName":"@loader_path/libidn2.0.dylib","dependencies":["/usr/lib/libSystem.B.dylib","@loader_path/libunistring.5.dylib"],"normalizedUUID":"72803E06-7946-5910-BB27-FEDE78806195"},
    "libnettle.9.dylib": {"name":"libnettle.9.dylib","relativePath":"lib/wine/aarch64-unix/libnettle.9.dylib","architecture":"arm64","sha256":"87a1345eca9cf49e8eaf815de956303942d0f882f9ee3bac7d27a17d7884a76f","installName":"@loader_path/libnettle.9.dylib","dependencies":["/usr/lib/libSystem.B.dylib"],"normalizedUUID":"9A450076-B516-5F90-B81E-6A9F29921766"},
    "libtasn1.6.dylib": {"name":"libtasn1.6.dylib","relativePath":"lib/wine/aarch64-unix/libtasn1.6.dylib","architecture":"arm64","sha256":"d4204a24c0a09fba7a3888b160fb3f9cff71e073e1810d6d6e34e99781e699dd","installName":"@loader_path/libtasn1.6.dylib","dependencies":["/usr/lib/libSystem.B.dylib"],"normalizedUUID":"C3DD0D29-CDBB-5432-BA86-2408238AA7C0"},
    "libunistring.5.dylib": {"name":"libunistring.5.dylib","relativePath":"lib/wine/aarch64-unix/libunistring.5.dylib","architecture":"arm64","sha256":"e15bc4ac96c8b245843129ab6661acb9e192644caa197a41184a574ebe95d18e","installName":"@loader_path/libunistring.5.dylib","dependencies":["/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation","/System/Library/Frameworks/CoreServices.framework/Versions/A/CoreServices","/usr/lib/libSystem.B.dylib"],"normalizedUUID":"509FB2C4-0D67-5EE4-A926-B279A18CF859"},
}
DXMT_SIGNING_EVIDENCE_FILENAME = "DXMTSigningTransformation.json"
DXMT_SIGNING_TRANSFORMATION_LAYOUT = (
    (
        "native-bridge",
        "artifacts",
        "lib/wine/aarch64-unix/winemetal.so",
        "lib/protonmac/renderers/dxmt/wine/aarch64-unix/winemetal.so",
    ),
    (
        "macdrv-provider",
        "wineProvider.macdrv",
        "lib/wine/aarch64-unix/winemac.so",
        "lib/wine/aarch64-unix/winemac.so",
    ),
    (
        "surface-registry-provider",
        "wineProvider.surfaceRegistry",
        "lib/wine/aarch64-unix/win32u.so",
        "lib/wine/aarch64-unix/win32u.so",
    ),
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
}
PE_MACHINE_ARM64 = 0xAA64
PE_MACHINE_ARM64EC = 0xA641
PE_MACHINE_ARM64X = 0xA64E
PE_MACHINE_I386 = 0x014C
PE_MACHINE_X86_64 = 0x8664
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C
MH_MAGIC_64 = 0xFEEDFACF
MH_EXECUTE = 0x2
LC_SEGMENT_64 = 0x19
LC_VERSION_MIN_MACOSX = 0x24
LC_BUILD_VERSION = 0x32
PLATFORM_MACOS = 1
FAT_MAGIC = b"\xca\xfe\xba\xbe"
FAT_CIGAM = b"\xbe\xba\xfe\xca"
FAT_MAGIC_64 = b"\xca\xfe\xba\xbf"
FAT_CIGAM_64 = b"\xbf\xba\xfe\xca"
ARM64_HARD_PAGEZERO_SIZE = 0x1_0000_0000
ARM64EC_MINIMUM_MACOS = (14, 0, 0)
ARM64_X18_ABI_MINIMUM_MACOS = (14, 0, 0)
ARM64_X18_ABI_SDK = (12, 3, 0)
ARM64_X18_ABI_HOST_EXECUTABLES = (
    "bin/wine",
    "lib/wine/aarch64-unix/wine",
)
EXPECTED_DARWIN_X18_ABI = {
    "minimumMacOS": "14.0",
    "sdkVersion": "12.3",
    "preservationThresholdSDK": "13.0",
    "privateEntitlementAllowed": False,
    "requiredHostExecutables": list(ARM64_X18_ABI_HOST_EXECUTABLES),
}
SHADOW_FEX_UNIX_HELPER_NAME = "libarm64ecfex-protonmac-shadow-v2.so"
WOW64_SHADOW_FEX_UNIX_HELPER_NAME = "libwow64fex-protonmac-shadow-v1.so"
PROC_PIDARCHINFO = 19
DISALLOWED_RUNTIME_XATTRS = frozenset(
    {
        "com.apple.quarantine",
    }
)
EXPECTED_FEX_EMULATOR_REGISTRY = """REGEDIT4

[HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Wow64\\amd64]
@="libarm64ecfex.dll"

[HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Wow64\\x86]
@="libwow64fex.dll"
"""
FEX_WINE_INF_RELATIVE_PATH = "share/wine/wine.inf"
EXPECTED_FEX_WINE_INF_NTARM64_LINES = (
    'HKLM,Software\\Microsoft\\Wow64\\amd64,,2,"libarm64ecfex.dll"',
    'HKLM,Software\\Microsoft\\Wow64\\arm,,2,"wowarmhw.dll"',
    'HKLM,Software\\Microsoft\\Wow64\\x86,,2,"libwow64fex.dll"',
)


def fex_wine_inf_default_errors(path: Path) -> list[str]:
    """Validate the defaults used before the first WoW64 child is launched."""

    if not path.is_file() or path.is_symlink():
        return [f"CPU stage is missing regular {FEX_WINE_INF_RELATIVE_PATH}"]
    try:
        contents = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        return [f"cannot read {FEX_WINE_INF_RELATIVE_PATH}: {error}"]
    match = re.search(
        r"(?ms)^\[CurrentVersionWow64\.ntarm64\]\r?\n"
        r"(?P<body>.*?)(?=^\[|\Z)",
        contents,
    )
    if match is None:
        return ["wine.inf is missing [CurrentVersionWow64.ntarm64]"]
    body_lines = tuple(line.rstrip("\r") for line in match.group("body").splitlines())
    missing = [
        line
        for line in EXPECTED_FEX_WINE_INF_NTARM64_LINES
        if body_lines.count(line) != 1
    ]
    if missing:
        return [
            "wine.inf does not select the pinned FEX emulator DLLs before first WoW64 boot"
        ]
    if any("xtajit" in line.casefold() for line in body_lines):
        return ["wine.inf retains an xtajit default in [CurrentVersionWow64.ntarm64]"]
    return []


class HarnessError(RuntimeError):
    """An expected validation or gate failure."""


def minimal_probe_environment(
    overrides: Mapping[str, str],
    *,
    path_prefixes: Iterable[str | Path] = (),
    source: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return the complete allowlisted environment for a probe process.

    Probe children must never inherit the caller's complete environment: Wine
    exposes most host variables to Windows code, and developer shells commonly
    contain credentials.  Only non-secret user identity fields are selected
    from ``source`` (or the current process), while locale and system search
    paths are deterministic.  Callers explicitly provide every runtime-specific
    variable through ``overrides``.
    """

    parent = os.environ if source is None else source
    home = parent.get("HOME") or str(Path.home())
    user = parent.get("USER") or parent.get("LOGNAME") or Path(home).name or "protonmac"
    logname = parent.get("LOGNAME") or user

    path_entries: list[str] = []
    for entry in (*path_prefixes, "/usr/bin", "/bin", "/usr/sbin", "/sbin"):
        value = str(entry)
        if value and value not in path_entries:
            path_entries.append(value)

    environment = {
        "HOME": home,
        "USER": user,
        "LOGNAME": logname,
        "LANG": "C",
        "PATH": ":".join(path_entries),
    }
    for key, value in overrides.items():
        if not key or "=" in key or "\0" in key:
            raise HarnessError(f"invalid probe environment key: {key!r}")
        if "\0" in value:
            raise HarnessError(f"probe environment value for {key!r} contains NUL")
        environment[key] = value
    return environment


@dataclass(frozen=True)
class Arm64MachOSlice:
    """Validated metadata for one thin ARM64 slice, including ARM64e."""

    offset: int
    size: int
    cpu_subtype: int
    file_type: int
    pagezero_size: int | None
    minimum_macos: tuple[int, int, int] | None
    sdk_macos: tuple[int, int, int] | None

    @property
    def label(self) -> str:
        return f"ARM64 slice at file offset 0x{self.offset:x}"


def load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise HarnessError(f"cannot read JSON {path}: {error}") from error
    if not isinstance(value, dict):
        raise HarnessError(f"{path} must contain a JSON object")
    return value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _require_relative_path(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise HarnessError(f"{label} must be a non-empty string")
    candidate = Path(value)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise HarnessError(f"{label} must remain relative: {value!r}")
    return value


def find_disallowed_runtime_xattrs(root: Path) -> dict[str, list[str]]:
    """Return quarantine metadata attached to regular runtime files.

    A single recursive ``xattr`` invocation keeps inspection practical for a
    Wine tree with thousands of files.  The output contains attribute names,
    not values, in ``path: attribute`` form.  Parsing from the known attribute
    suffix preserves paths containing colons.  Runtime assembly separately
    rejects newlines in regular-file paths. System-managed
    ``com.apple.provenance`` is retained; signing/notarization supplies the
    distribution trust decision.
    """

    resolved_root = root.expanduser().resolve()
    result = subprocess.run(
        ["/usr/bin/xattr", "-r", str(resolved_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise HarnessError(f"cannot enumerate runtime extended attributes: {detail}")
    found: dict[str, set[str]] = {}
    for line in result.stdout.splitlines():
        for attribute in DISALLOWED_RUNTIME_XATTRS:
            suffix = f": {attribute}"
            if not line.endswith(suffix):
                continue
            candidate = Path(line[: -len(suffix)])
            try:
                resolved = candidate.resolve(strict=True)
            except OSError:
                continue
            if (
                not _is_relative_to(resolved, resolved_root)
                or candidate.is_symlink()
                or not candidate.is_file()
            ):
                continue
            relative = resolved.relative_to(resolved_root).as_posix()
            found.setdefault(relative, set()).add(attribute)
    return {path: sorted(attributes) for path, attributes in sorted(found.items())}


def summarize_xattr_findings(
    findings: dict[str, list[str]],
    limit: int = 20,
) -> str:
    entries = [
        f"{path} ({', '.join(attributes)})"
        for path, attributes in findings.items()
    ]
    visible = entries[:limit]
    if len(entries) > limit:
        visible.append(f"... and {len(entries) - limit} more regular files")
    return ", ".join(visible)


def _matches_signed_component(
    component: dict[str, Any], expected: dict[str, Any]
) -> bool:
    """Allow only a Developer-ID postimage digest to differ from the lock."""

    source = component.get("sourceSha256")
    if source is None:
        return component == expected
    if set(component) != set(expected) | {"sourceSha256"}:
        return False
    return (
        isinstance(source, str)
        and SHA256_RE.fullmatch(source) is not None
        and source == expected["sha256"]
        and isinstance(component.get("sha256"), str)
        and SHA256_RE.fullmatch(component["sha256"]) is not None
        and component["sha256"] != source
        and all(component.get(key) == value for key, value in expected.items() if key != "sha256")
    )


def _validate_native_dependency_bundle_manifest(
    document: dict[str, Any],
) -> list[str]:
    """Validate the immutable, runtime-contained FreeType/libpng declaration."""

    errors: list[str] = []
    bundle = document.get("nativeDependencyBundle")
    if bundle is None:
        return errors
    expected_keys = {
        "schemaVersion",
        "libraryRelativePath",
        "lockRelativePath",
        "lockSha256",
        "evidenceRelativePath",
        "evidenceSha256",
        "components",
    }
    if not isinstance(bundle, dict):
        return ["nativeDependencyBundle must be an object"]
    if set(bundle) != expected_keys:
        errors.append("nativeDependencyBundle fields differ from schema version 1")
    for key, expected in {
        "schemaVersion": 1,
        "libraryRelativePath": NATIVE_DEPENDENCY_LIBRARY_RELATIVE_PATH,
        "lockRelativePath": NATIVE_DEPENDENCY_LOCK_RELATIVE_PATH,
        "lockSha256": NATIVE_DEPENDENCY_LOCK_SHA256,
        "evidenceRelativePath": NATIVE_DEPENDENCY_EVIDENCE_RELATIVE_PATH,
    }.items():
        if bundle.get(key) != expected:
            errors.append(f"nativeDependencyBundle.{key} must equal {expected!r}")
    evidence_hash = bundle.get("evidenceSha256")
    if not isinstance(evidence_hash, str) or not SHA256_RE.fullmatch(evidence_hash):
        errors.append(
            "nativeDependencyBundle.evidenceSha256 must be a lowercase SHA-256"
        )
    components = bundle.get("components")
    if not isinstance(components, list):
        errors.append("nativeDependencyBundle.components must be an array")
        return errors
    by_name: dict[str, dict[str, Any]] = {}
    for component in components:
        if not isinstance(component, dict):
            errors.append("nativeDependencyBundle component must be an object")
            continue
        name = component.get("name")
        if not isinstance(name, str) or name in by_name:
            errors.append("nativeDependencyBundle component names must be unique strings")
            continue
        by_name[name] = component
    if set(by_name) != set(NATIVE_DEPENDENCY_COMPONENTS):
        errors.append(
            "nativeDependencyBundle must contain exactly locked FreeType and libpng"
        )
    for name, expected in NATIVE_DEPENDENCY_COMPONENTS.items():
        component = by_name.get(name)
        if component is not None and not _matches_signed_component(component, expected):
            errors.append(f"nativeDependencyBundle component {name} differs from lock")
    provenance = document.get("provenance")
    if isinstance(provenance, dict):
        expected_provenance = {
            "nativeDependencyLockFile": bundle.get("lockRelativePath"),
            "nativeDependencyLockSha256": bundle.get("lockSha256"),
            "nativeDependencyEvidenceFile": bundle.get("evidenceRelativePath"),
            "nativeDependencyEvidenceSha256": bundle.get("evidenceSha256"),
        }
        for key, expected in expected_provenance.items():
            if provenance.get(key) != expected:
                errors.append(
                    f"provenance.{key} must match nativeDependencyBundle"
                )
    return errors


def _validate_native_tls_bundle_manifest(document: dict[str, Any]) -> list[str]:
    """Validate the optional, runtime-contained GnuTLS dependency declaration."""

    errors: list[str] = []
    bundle = document.get("nativeTLSBundle")
    if bundle is None:
        return errors
    expected_keys = {
        "schemaVersion", "libraryRelativePath", "lockRelativePath", "lockSha256",
        "evidenceRelativePath", "evidenceSha256", "components",
    }
    if not isinstance(bundle, dict):
        return ["nativeTLSBundle must be an object"]
    if set(bundle) != expected_keys:
        errors.append("nativeTLSBundle fields differ from schema version 1")
    for key, expected in {
        "schemaVersion": 1,
        "libraryRelativePath": NATIVE_TLS_LIBRARY_RELATIVE_PATH,
        "lockRelativePath": NATIVE_TLS_LOCK_RELATIVE_PATH,
        "lockSha256": NATIVE_TLS_LOCK_SHA256,
        "evidenceRelativePath": NATIVE_TLS_EVIDENCE_RELATIVE_PATH,
    }.items():
        if bundle.get(key) != expected:
            errors.append(f"nativeTLSBundle.{key} must equal {expected!r}")
    if not isinstance(bundle.get("evidenceSha256"), str) or not SHA256_RE.fullmatch(bundle["evidenceSha256"]):
        errors.append("nativeTLSBundle.evidenceSha256 must be a lowercase SHA-256")
    components = bundle.get("components")
    if not isinstance(components, list):
        return errors + ["nativeTLSBundle.components must be an array"]
    by_name: dict[str, dict[str, Any]] = {}
    for component in components:
        if not isinstance(component, dict) or not isinstance(component.get("name"), str) or component["name"] in by_name:
            errors.append("nativeTLSBundle component names must be unique objects")
            continue
        by_name[component["name"]] = component
    if set(by_name) != set(NATIVE_TLS_COMPONENTS):
        errors.append("nativeTLSBundle must contain exactly the seven locked TLS components")
    for name, expected in NATIVE_TLS_COMPONENTS.items():
        if name in by_name and not _matches_signed_component(by_name[name], expected):
            errors.append(f"nativeTLSBundle component {name} differs from lock")
    provenance = document.get("provenance")
    if isinstance(provenance, dict):
        for key, expected in {
            "nativeTLSLockFile": bundle.get("lockRelativePath"),
            "nativeTLSLockSha256": bundle.get("lockSha256"),
            "nativeTLSEvidenceFile": bundle.get("evidenceRelativePath"),
            "nativeTLSEvidenceSha256": bundle.get("evidenceSha256"),
        }.items():
            if provenance.get(key) != expected:
                errors.append(f"provenance.{key} must match nativeTLSBundle")
    return errors


def validate_runtime_manifest(document: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    native_declaration = None
    try:
        native_declaration = parse_native4k_declaration(document)
    except Native4KDeclarationError as error:
        errors.append('invalid native execution declaration: ' + str(error))
    if native_declaration is not None and document.get('minimumMacOS') != '26.5':
        errors.append('Native4K minimumMacOS must be 26.5')
    if document.get("schemaVersion") != 1:
        errors.append("schemaVersion must be 1")
    errors.extend(_validate_native_dependency_bundle_manifest(document))
    errors.extend(_validate_native_tls_bundle_manifest(document))
    version = document.get("version")
    if not isinstance(version, str) or not version.strip():
        errors.append("version must be a non-empty string")
    artifact_stage = document.get("artifactStage")
    launchable = document.get("launchable")
    steam_support = document.get("windowsSteamSupport", "unavailable")
    if steam_support not in {"unavailable", "experimental-fex"}:
        errors.append(
            "windowsSteamSupport must be omitted, unavailable, or experimental-fex"
        )
    compatibility_profiles = document.get("compatibilityProfiles", [])
    if (
        not isinstance(compatibility_profiles, list)
        or not all(isinstance(item, str) and item for item in compatibility_profiles)
        or len(compatibility_profiles) != len(set(compatibility_profiles))
    ):
        errors.append(
            "compatibilityProfiles must be an array of unique non-empty strings"
        )
        compatibility_profiles = []
    else:
        unknown_profiles = sorted(
            set(compatibility_profiles) - KNOWN_RUNTIME_COMPATIBILITY_PROFILES
        )
        if unknown_profiles:
            errors.append(
                "compatibilityProfiles contains unknown profile(s): "
                + ", ".join(unknown_profiles)
            )
    if compatibility_profiles and (
        launchable is not True or steam_support != "experimental-fex"
    ):
        errors.append(
            "compatibilityProfiles require a launchable experimental-fex Windows Steam runtime"
        )
    broker_schemas = document.get("steamChildLaunchPolicySchemas", [])
    if (
        not isinstance(broker_schemas, list)
        or not all(type(item) is int and item > 0 for item in broker_schemas)
        or len(broker_schemas) != len(set(broker_schemas))
    ):
        errors.append(
            "steamChildLaunchPolicySchemas must be an array of unique positive integers"
        )
        broker_schemas = []
    unknown_broker_schemas = sorted(
        set(broker_schemas) - KNOWN_STEAM_CHILD_LAUNCH_POLICY_SCHEMAS
    )
    if unknown_broker_schemas:
        errors.append(
            "steamChildLaunchPolicySchemas contains unknown schema(s): "
            + ", ".join(str(item) for item in unknown_broker_schemas)
        )
    if "steam-games-v1" in compatibility_profiles:
        if broker_schemas != [1]:
            errors.append(
                "steam-games-v1 requires steamChildLaunchPolicySchemas to equal [1]"
            )
    elif broker_schemas:
        errors.append(
            "steamChildLaunchPolicySchemas require the steam-games-v1 compatibility profile"
        )
    stable_loader_schemas = document.get("stableLoaderSchemas", [])
    if (
        not isinstance(stable_loader_schemas, list)
        or not all(type(item) is int and item > 0 for item in stable_loader_schemas)
        or len(stable_loader_schemas) != len(set(stable_loader_schemas))
    ):
        errors.append("stableLoaderSchemas must be an array of unique positive integers")
        stable_loader_schemas = []
    unknown_stable_loader_schemas = sorted(
        set(stable_loader_schemas) - KNOWN_STABLE_LOADER_SCHEMAS
    )
    if unknown_stable_loader_schemas:
        errors.append(
            "stableLoaderSchemas contains unknown schema(s): "
            + ", ".join(str(item) for item in unknown_stable_loader_schemas)
        )
    if stable_loader_schemas and native_declaration is None:
        errors.append("stableLoaderSchemas require a Native4K execution declaration")
    game_render_mode_schemas = document.get("gameRenderModeSchemas", [])
    if (
        not isinstance(game_render_mode_schemas, list)
        or not all(type(item) is int and item > 0 for item in game_render_mode_schemas)
        or len(game_render_mode_schemas) != len(set(game_render_mode_schemas))
    ):
        errors.append("gameRenderModeSchemas must be an array of unique positive integers")
        game_render_mode_schemas = []
    unknown_game_render_mode_schemas = sorted(
        set(game_render_mode_schemas) - KNOWN_GAME_RENDER_MODE_SCHEMAS
    )
    if unknown_game_render_mode_schemas:
        errors.append(
            "gameRenderModeSchemas contains unknown schema(s): "
            + ", ".join(str(item) for item in unknown_game_render_mode_schemas)
        )
    if game_render_mode_schemas and native_declaration is None:
        errors.append("gameRenderModeSchemas require a Native4K execution declaration")
    frame_generation_schemas = document.get("frameGenerationSchemas", [])
    if (
        not isinstance(frame_generation_schemas, list)
        or not all(type(item) is int and item > 0 for item in frame_generation_schemas)
        or len(frame_generation_schemas) != len(set(frame_generation_schemas))
    ):
        errors.append("frameGenerationSchemas must be an array of unique positive integers")
        frame_generation_schemas = []
    unknown_frame_generation_schemas = sorted(
        set(frame_generation_schemas) - KNOWN_FRAME_GENERATION_SCHEMAS
    )
    if unknown_frame_generation_schemas:
        errors.append(
            "frameGenerationSchemas contains unknown schema(s): "
            + ", ".join(str(item) for item in unknown_frame_generation_schemas)
        )
    if frame_generation_schemas and native_declaration is None:
        errors.append("frameGenerationSchemas require a Native4K execution declaration")
    shader_prebuild_schemas = document.get("shaderPrebuildSchemas", [])
    if (
        not isinstance(shader_prebuild_schemas, list)
        or not all(type(item) is int and item > 0 for item in shader_prebuild_schemas)
        or len(shader_prebuild_schemas) != len(set(shader_prebuild_schemas))
    ):
        errors.append("shaderPrebuildSchemas must be an array of unique positive integers")
        shader_prebuild_schemas = []
    unknown_shader_prebuild_schemas = sorted(
        set(shader_prebuild_schemas) - KNOWN_SHADER_PREBUILD_SCHEMAS
    )
    if unknown_shader_prebuild_schemas:
        errors.append(
            "shaderPrebuildSchemas contains unknown schema(s): "
            + ", ".join(str(item) for item in unknown_shader_prebuild_schemas)
        )
    if 2 in shader_prebuild_schemas and shader_prebuild_schemas != [1, 2]:
        errors.append("shaderPrebuildSchemas schema 2 requires [1, 2]")
    if shader_prebuild_schemas and native_declaration is None:
        errors.append("shaderPrebuildSchemas require a Native4K execution declaration")
    launchable_capabilities = (
        WOW64_LAUNCHABLE_CAPABILITIES
        if steam_support == "experimental-fex"
        else LAUNCHABLE_CAPABILITIES
    )
    if native_declaration is not None:
        launchable_capabilities = {**launchable_capabilities, 'guestAddressModel': 'direct'}
    if artifact_stage == "host-baseline" and launchable is False:
        expected_fields = HOST_BASELINE_CAPABILITIES
        expected_renderers: dict[str, Any] = {}
        if steam_support != "unavailable":
            errors.append("host-baseline artifacts cannot declare Windows Steam support")
    elif artifact_stage == "cpu" and launchable is True:
        expected_fields = {**launchable_capabilities, "artifactStage": "cpu"}
        expected_renderers = {}
    elif artifact_stage == "graphics" and launchable is True:
        expected_fields = {**launchable_capabilities, "artifactStage": "graphics"}
        expected_renderers = EXPECTED_DXMT_ARCHITECTURES
    else:
        expected_fields = COMMON_RUNTIME_FIELDS
        expected_renderers = {}
        errors.append(
            "artifactStage/launchable must be host-baseline/false, cpu/true, or graphics/true"
        )
    for key, expected in expected_fields.items():
        if document.get(key) != expected:
            errors.append(f"{key} must equal {json.dumps(expected, sort_keys=True)}")
    renderer_architectures = document.get("rendererComponentArchitectures")
    if renderer_architectures != expected_renderers:
        errors.append(
            "rendererComponentArchitectures does not match artifactStage"
        )
    signing = document.get("signing")
    identity = signing.get("identity") if isinstance(signing, dict) else None
    if native_declaration is not None and identity == '-':
        errors.append('Native4K requires a normally signed runtime, not an ad-hoc candidate')
    if not isinstance(signing, dict):
        errors.append("signing must be an object")
    elif (
        not isinstance(identity, str)
        or not identity
        or signing.get("hardenedRuntime") is not True
        or signing.get("timestampRequested") != (identity != "-")
    ):
        errors.append("signing identity/hardenedRuntime/timestampRequested is inconsistent")
    transformed_native_components = any(
        isinstance(bundle, dict)
        and isinstance(bundle.get("components"), list)
        and any(
            isinstance(component, dict) and "sourceSha256" in component
            for component in bundle["components"]
        )
        for bundle in (
            document.get("nativeDependencyBundle"),
            document.get("nativeTLSBundle"),
        )
    )
    if transformed_native_components and (
        not isinstance(signing, dict)
        or not isinstance(identity, str)
        or identity == "-"
        or signing.get("hardenedRuntime") is not True
        or signing.get("timestampRequested") is not True
    ):
        errors.append(
            "signed native component transformations require a timestamped non-ad-hoc Developer-ID signing identity"
        )
    entitlements = document.get("jitEntitlements")
    if not isinstance(entitlements, list) or not all(
        isinstance(item, str) and item for item in entitlements
    ):
        errors.append("jitEntitlements must be an array of non-empty strings")
    else:
        expected_entitlements = ["com.apple.security.cs.allow-jit"]
        if identity == "-":
            expected_entitlements.append("com.apple.security.cs.disable-library-validation")
        if entitlements != expected_entitlements:
            errors.append(
                "jitEntitlements must use the signing-identity-specific narrow allowlist"
            )
    provenance = document.get("provenance")
    if not isinstance(provenance, dict):
        errors.append("provenance must be an object")
    else:
        try:
            _require_relative_path(provenance.get("lockFile"), "provenance.lockFile")
        except HarnessError as error:
            errors.append(str(error))
        lock_sha = provenance.get("lockSha256")
        if not isinstance(lock_sha, str) or not SHA256_RE.fullmatch(lock_sha):
            errors.append("provenance.lockSha256 must be a lowercase SHA-256")
        if launchable is True:
            for path_key in ("forkEvidenceFile", "forkLockFile"):
                try:
                    _require_relative_path(
                        provenance.get(path_key), f"provenance.{path_key}"
                    )
                except HarnessError as error:
                    errors.append(str(error))
            for hash_key in ("forkEvidenceSha256", "forkLockSha256"):
                value = provenance.get(hash_key)
                if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
                    errors.append(
                        f"provenance.{hash_key} must be a lowercase SHA-256"
                    )
        if artifact_stage == "graphics" and launchable is True:
            for path_key, hash_key in DXMT_PROVENANCE_PAIRS:
                try:
                    _require_relative_path(
                        provenance.get(path_key), f"provenance.{path_key}"
                    )
                except HarnessError as error:
                    errors.append(str(error))
                value = provenance.get(hash_key)
                if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
                    errors.append(
                        f"provenance.{hash_key} must be a lowercase SHA-256"
                    )
        else:
            for path_key, hash_key in DXMT_PROVENANCE_PAIRS:
                if path_key in provenance or hash_key in provenance:
                    errors.append(
                        f"provenance.{path_key}/{hash_key} are graphics-only"
                    )
        if native_declaration is not None:
            if provenance.get('nativeDependencySigningEvidenceFile') != 'NativeDependencySigning.json':
                errors.append('Native4K native dependency signing evidence path is invalid')
            dependency_signing_sha = provenance.get('nativeDependencySigningEvidenceSha256')
            if not isinstance(dependency_signing_sha, str) or not SHA256_RE.fullmatch(dependency_signing_sha):
                errors.append('Native4K native dependency signing evidence hash is invalid')
            for label in ('Build', 'Signing'):
                path_key = 'nativeExecution' + label + 'EvidenceFile'
                hash_key = 'nativeExecution' + label + 'EvidenceSha256'
                try:
                    _require_relative_path(provenance.get(path_key), 'provenance.' + path_key)
                except HarnessError as error:
                    errors.append(str(error))
                if not isinstance(provenance.get(hash_key), str) or not SHA256_RE.fullmatch(provenance[hash_key]):
                    errors.append('provenance.' + hash_key + ' must be a lowercase SHA-256')
            try:
                _require_relative_path(provenance.get('nativeExecutionCPUProbeLockFile'),
                                       'provenance.nativeExecutionCPUProbeLockFile')
            except HarnessError as error:
                errors.append(str(error))
            cpu_lock_sha = provenance.get('nativeExecutionCPUProbeLockSha256')
            if not isinstance(cpu_lock_sha, str) or not SHA256_RE.fullmatch(cpu_lock_sha):
                errors.append('provenance.nativeExecutionCPUProbeLockSha256 must be a lowercase SHA-256')
        elif any(key.startswith(('nativeExecution', 'nativeDependencySigning')) for key in provenance):
            errors.append('Native4K provenance requires an explicit native declaration')
        path_key, hash_key = WINE_INCREMENTAL_PROVENANCE_PAIR
        if path_key in provenance or hash_key in provenance:
            try:
                _require_relative_path(
                    provenance.get(path_key), f"provenance.{path_key}"
                )
            except HarnessError as error:
                errors.append(str(error))
            value = provenance.get(hash_key)
            if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
                errors.append(
                    f"provenance.{hash_key} must be a lowercase SHA-256"
                )
        native_keys = {
            key for pair in NATIVE_DEPENDENCY_PROVENANCE_PAIRS for key in pair
        }
        if any(key in provenance for key in native_keys):
            for path_key, hash_key in NATIVE_DEPENDENCY_PROVENANCE_PAIRS:
                try:
                    _require_relative_path(
                        provenance.get(path_key), f"provenance.{path_key}"
                    )
                except HarnessError as error:
                    errors.append(str(error))
                value = provenance.get(hash_key)
                if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
                    errors.append(
                        f"provenance.{hash_key} must be a lowercase SHA-256"
                    )
        tls_keys = {key for pair in NATIVE_TLS_PROVENANCE_PAIRS for key in pair}
        if any(key in provenance for key in tls_keys):
            for path_key, hash_key in NATIVE_TLS_PROVENANCE_PAIRS:
                try:
                    _require_relative_path(
                        provenance.get(path_key), f"provenance.{path_key}"
                    )
                except HarnessError as error:
                    errors.append(str(error))
                value = provenance.get(hash_key)
                if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
                    errors.append(
                        f"provenance.{hash_key} must be a lowercase SHA-256"
                    )
    gate = document.get("gate")
    if gate is not None and not isinstance(gate, dict):
        errors.append("gate must be null or an object")
    return errors


def validate_source_lock(document: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if document.get("schemaVersion") != 1:
        errors.append("schemaVersion must be 1")
    if document.get("target") != "arm64ec-fex":
        errors.append("target must be arm64ec-fex")
    if document.get("minimumMacOS") != "14.0":
        errors.append("minimumMacOS must be 14.0 for this spike")
    if document.get("darwinX18ABI") != EXPECTED_DARWIN_X18_ABI:
        errors.append(
            "darwinX18ABI must retain the exact public minos 14.0 / SDK 12.3 "
            "x18-preservation contract and forbid the private entitlement"
        )
    apple_toolchain = document.get("appleToolchain")
    expected_apple_toolchain_keys = {
        "xcodeVersion",
        "xcodeBuild",
        "macOSSDKVersion",
    }
    if not isinstance(apple_toolchain, dict):
        errors.append("appleToolchain must be an object")
    elif set(apple_toolchain) != expected_apple_toolchain_keys:
        errors.append("appleToolchain fields differ from schema version 1")
    else:
        for key in sorted(expected_apple_toolchain_keys):
            value = apple_toolchain.get(key)
            if not isinstance(value, str) or not value:
                errors.append(f"appleToolchain.{key} must be a non-empty string")
    sources = document.get("sources")
    if not isinstance(sources, dict):
        return errors + ["sources must be an object"]
    missing = REQUIRED_SOURCES - set(sources)
    extra = set(sources) - REQUIRED_SOURCES
    if missing:
        errors.append(f"missing source locks: {', '.join(sorted(missing))}")
    if extra:
        errors.append(f"unknown source locks: {', '.join(sorted(extra))}")
    for name in sorted(REQUIRED_SOURCES & set(sources)):
        entry = sources[name]
        if not isinstance(entry, dict):
            errors.append(f"sources.{name} must be an object")
            continue
        repository = entry.get("repository")
        if not isinstance(repository, str) or not repository.startswith("https://"):
            errors.append(f"sources.{name}.repository must be an HTTPS URL")
        if not isinstance(entry.get("ref"), str) or not entry["ref"]:
            errors.append(f"sources.{name}.ref must be non-empty")
        if not isinstance(entry.get("commit"), str) or not COMMIT_RE.fullmatch(entry["commit"]):
            errors.append(f"sources.{name}.commit must be a lowercase 40-character Git SHA")
        if not isinstance(entry.get("license"), str) or not entry["license"]:
            errors.append(f"sources.{name}.license must be non-empty")
        if not isinstance(entry.get("submodules"), bool):
            errors.append(f"sources.{name}.submodules must be boolean")
        required_paths = entry.get("requiredPaths")
        if not isinstance(required_paths, list) or not required_paths:
            errors.append(f"sources.{name}.requiredPaths must be a non-empty array")
        else:
            for index, value in enumerate(required_paths):
                try:
                    _require_relative_path(value, f"sources.{name}.requiredPaths[{index}]")
                except HarnessError as error:
                    errors.append(str(error))
    requirements = document.get("toolchainRequirements")
    if not isinstance(requirements, dict):
        errors.append("toolchainRequirements must be an object")
    else:
        expected_tools = [
            "aarch64-w64-mingw32-clang",
            "aarch64-w64-mingw32-clang++",
            "aarch64-w64-mingw32-windres",
            "arm64ec-w64-mingw32-clang",
            "arm64ec-w64-mingw32-clang++",
            "arm64ec-w64-mingw32-windres",
            "i686-w64-mingw32-clang",
            "i686-w64-mingw32-clang++",
            "i686-w64-mingw32-windres",
            "x86_64-w64-mingw32-clang",
            "x86_64-w64-mingw32-clang++",
            "x86_64-w64-mingw32-windres",
        ]
        if requirements.get("llvmMingwExecutables") != expected_tools:
            errors.append("toolchainRequirements.llvmMingwExecutables has changed")
        if requirements.get("dxmtNativeLLVMMajor") != 15:
            errors.append("toolchainRequirements.dxmtNativeLLVMMajor must be 15 for DXMT v0.80")
    return errors


def inspect_host_apple_toolchain(document: dict[str, Any]) -> dict[str, Any]:
    """Compare the selected Apple build tools with the source-lock identity."""

    expected = document.get("appleToolchain")
    result: dict[str, Any] = {
        "expected": expected,
        "observed": None,
        "errors": [],
    }
    if not isinstance(expected, dict):
        result["errors"].append("appleToolchain must be an object")
        result["ok"] = False
        return result

    xcode = subprocess.run(
        ["/usr/bin/xcodebuild", "-version"],
        capture_output=True,
        text=True,
        check=False,
    )
    sdk = subprocess.run(
        ["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-version"],
        capture_output=True,
        text=True,
        check=False,
    )
    if xcode.returncode != 0:
        result["errors"].append("xcodebuild -version failed")
    if sdk.returncode != 0:
        result["errors"].append("xcrun could not identify the macOS SDK")

    xcode_lines = xcode.stdout.splitlines()
    if len(xcode_lines) != 2 or not xcode_lines[0].startswith("Xcode ") or not xcode_lines[1].startswith("Build version "):
        result["errors"].append("xcodebuild -version returned an unexpected shape")
    else:
        observed = {
            "xcodeVersion": xcode_lines[0].removeprefix("Xcode ").strip(),
            "xcodeBuild": xcode_lines[1].removeprefix("Build version ").strip(),
            "macOSSDKVersion": sdk.stdout.strip(),
        }
        result["observed"] = observed
        if observed != expected:
            result["errors"].append(
                "selected Apple toolchain differs from the provenance lock: "
                f"expected {expected}, observed {observed}"
            )
    result["ok"] = not result["errors"]
    return result


def _run_git(path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    environment = dict(os.environ, GIT_NO_REPLACE_OBJECTS="1")
    return subprocess.run(
        ["/usr/bin/git", "-C", str(path), *args],
        capture_output=True,
        text=True,
        check=False,
        env=environment,
    )


def _normalise_repository(value: str) -> str:
    return value.rstrip("/").removesuffix(".git").lower()


def inspect_source_checkout(
    lock: dict[str, Any], name: str, path: Path
) -> dict[str, Any]:
    sources = lock.get("sources", {})
    if name not in sources:
        raise HarnessError(f"unknown source name: {name}")
    root = path.expanduser().resolve()
    result: dict[str, Any] = {"name": name, "path": str(root), "errors": []}
    if not root.is_dir():
        result["errors"].append("checkout directory does not exist")
        result["ok"] = False
        return result
    head = _run_git(root, "rev-parse", "HEAD")
    if head.returncode != 0:
        result["errors"].append("not a Git checkout")
        result["ok"] = False
        return result
    result["head"] = head.stdout.strip()
    entry = sources[name]
    if result["head"] != entry["commit"]:
        result["errors"].append(
            f"HEAD {result['head']} does not match locked commit {entry['commit']}"
        )
    origin = _run_git(root, "remote", "get-url", "origin")
    result["origin"] = origin.stdout.strip() if origin.returncode == 0 else None
    if origin.returncode != 0 or _normalise_repository(result["origin"] or "") != _normalise_repository(
        entry["repository"]
    ):
        result["errors"].append(
            f"origin {result['origin']!r} does not match {entry['repository']!r}"
        )
    status = _run_git(root, "status", "--porcelain", "--untracked-files=all")
    dirty = [line for line in status.stdout.splitlines() if line]
    result["dirtyPaths"] = dirty
    if status.returncode != 0 or dirty:
        result["errors"].append("checkout is dirty; commit the port before building")
    missing_paths = [relative for relative in entry["requiredPaths"] if not (root / relative).exists()]
    result["missingRequiredPaths"] = missing_paths
    if missing_paths:
        result["errors"].append(
            f"missing required paths: {', '.join(missing_paths)}"
        )
    if entry["submodules"]:
        submodules = _run_git(root, "submodule", "status", "--recursive")
        result["submodules"] = submodules.stdout.splitlines()
        bad = [line for line in result["submodules"] if line.startswith(("-", "+", "U"))]
        if submodules.returncode != 0 or bad:
            result["errors"].append("submodules are missing or do not match the locked tree")
    result["ok"] = not result["errors"]
    return result


def _has_macho_magic(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(4) in MACHO_MAGICS
    except OSError:
        return False


def _decode_macho_version(value: int) -> tuple[int, int, int]:
    return ((value >> 16) & 0xFFFF, (value >> 8) & 0xFF, value & 0xFF)


def _encode_macho_version(value: tuple[int, int, int]) -> int:
    major, minor, patch = value
    if not (0 < major <= 0xFFFF and 0 <= minor <= 0xFF and 0 <= patch <= 0xFF):
        raise HarnessError(f"invalid Mach-O version tuple: {value!r}")
    return (major << 16) | (minor << 8) | patch


def format_macos_version(version: tuple[int, int, int]) -> str:
    major, minor, patch = version
    return f"{major}.{minor}.{patch}"


def _read_arm64_macho_slice(
    handle: Any,
    path: Path,
    slice_offset: int,
    slice_size: int,
    expected_cpu_subtype: int | None,
) -> Arm64MachOSlice | None:
    label = f"ARM64 slice at file offset 0x{slice_offset:x}"
    if slice_size < 32:
        if expected_cpu_subtype is not None:
            raise HarnessError(f"{label} is too small for a Mach-O 64 header: {path}")
        return None
    handle.seek(slice_offset)
    header = handle.read(32)
    if len(header) != 32:
        raise HarnessError(f"{label} header is truncated: {path}")
    if header[:4] == b"\xcf\xfa\xed\xfe":
        endian = "<"
    elif header[:4] == b"\xfe\xed\xfa\xcf":
        endian = ">"
    else:
        if expected_cpu_subtype is not None:
            raise HarnessError(f"{label} is not a thin 64-bit Mach-O image: {path}")
        return None
    (
        magic,
        cpu_type,
        cpu_subtype,
        file_type,
        command_count,
        command_bytes,
        _flags,
        _reserved,
    ) = struct.unpack(f"{endian}IiiIIIII", header)
    if magic != MH_MAGIC_64:
        if expected_cpu_subtype is not None:
            raise HarnessError(f"{label} has an invalid Mach-O magic: {path}")
        return None
    if cpu_type != CPU_TYPE_ARM64:
        if expected_cpu_subtype is not None:
            raise HarnessError(f"{label} architecture disagrees with its FAT entry: {path}")
        return None
    if endian != "<":
        raise HarnessError(f"{label} uses unsupported big-endian ARM64 encoding: {path}")
    if expected_cpu_subtype is not None and cpu_subtype != expected_cpu_subtype:
        raise HarnessError(f"{label} CPU subtype disagrees with its FAT entry: {path}")
    if command_bytes > 16 * 1024 * 1024:
        raise HarnessError(f"{label} has an unreasonable load-command table: {path}")
    if command_bytes > slice_size - 32:
        raise HarnessError(f"{label} load-command table exceeds its FAT slice: {path}")
    commands = handle.read(command_bytes)
    if len(commands) != command_bytes:
        raise HarnessError(f"{label} load-command table is truncated: {path}")

    offset = 0
    pagezero_size: int | None = None
    minimum_versions: list[tuple[int, int, int]] = []
    sdk_versions: list[tuple[int, int, int]] = []
    for _ in range(command_count):
        if offset + 8 > len(commands):
            raise HarnessError(f"{label} load-command header is truncated: {path}")
        command, size = struct.unpack_from("<II", commands, offset)
        if size < 8 or size % 8 != 0 or offset + size > len(commands):
            raise HarnessError(f"{label} load command has an invalid size: {path}")
        if command == LC_SEGMENT_64:
            if size < 72:
                raise HarnessError(f"{label} LC_SEGMENT_64 command is truncated: {path}")
            segment_name = commands[offset + 8 : offset + 24].split(b"\0", 1)[0]
            if segment_name == b"__PAGEZERO":
                if pagezero_size is not None:
                    raise HarnessError(f"{label} has multiple __PAGEZERO segments: {path}")
                vm_address, vm_size, file_offset, file_size = struct.unpack_from(
                    "<QQQQ", commands, offset + 24
                )
                max_protection, initial_protection = struct.unpack_from(
                    "<ii", commands, offset + 56
                )
                if (
                    vm_address != 0
                    or file_offset != 0
                    or file_size != 0
                    or max_protection != 0
                    or initial_protection != 0
                ):
                    raise HarnessError(f"{label} has a malformed __PAGEZERO segment: {path}")
                pagezero_size = vm_size
        elif command == LC_VERSION_MIN_MACOSX:
            if size < 16:
                raise HarnessError(f"{label} LC_VERSION_MIN_MACOSX is truncated: {path}")
            minimum, sdk = struct.unpack_from("<II", commands, offset + 8)
            minimum_versions.append(_decode_macho_version(minimum))
            sdk_versions.append(_decode_macho_version(sdk))
        elif command == LC_BUILD_VERSION:
            if size < 24:
                raise HarnessError(f"{label} LC_BUILD_VERSION is truncated: {path}")
            platform, minimum, sdk, tool_count = struct.unpack_from("<IIII", commands, offset + 8)
            if tool_count > (size - 24) // 8:
                raise HarnessError(f"{label} LC_BUILD_VERSION tool table is truncated: {path}")
            if platform == PLATFORM_MACOS:
                minimum_versions.append(_decode_macho_version(minimum))
                sdk_versions.append(_decode_macho_version(sdk))
        offset += size
    if offset != len(commands):
        raise HarnessError(f"{label} load-command count and size disagree: {path}")
    if file_type == MH_EXECUTE and pagezero_size is None:
        raise HarnessError(f"{label} executable has no __PAGEZERO segment: {path}")
    unique_minimums = set(minimum_versions)
    if any(version[0] == 0 for version in unique_minimums):
        raise HarnessError(f"{label} has an invalid zero macOS minimum version: {path}")
    if len(unique_minimums) > 1:
        versions = ", ".join(sorted(format_macos_version(value) for value in unique_minimums))
        raise HarnessError(f"{label} has conflicting macOS minimum versions ({versions}): {path}")
    unique_sdks = set(sdk_versions)
    if any(version[0] == 0 for version in unique_sdks):
        raise HarnessError(f"{label} has an invalid zero macOS SDK version: {path}")
    if len(unique_sdks) > 1:
        versions = ", ".join(sorted(format_macos_version(value) for value in unique_sdks))
        raise HarnessError(f"{label} has conflicting macOS SDK versions ({versions}): {path}")
    minimum_macos = next(iter(unique_minimums)) if unique_minimums else None
    sdk_macos = next(iter(unique_sdks)) if unique_sdks else None
    return Arm64MachOSlice(
        offset=slice_offset,
        size=slice_size,
        cpu_subtype=cpu_subtype,
        file_type=file_type,
        pagezero_size=pagezero_size,
        minimum_macos=minimum_macos,
        sdk_macos=sdk_macos,
    )


def arm64_macho_slices(path: Path) -> list[Arm64MachOSlice]:
    """Return every validated ARM64/ARM64e slice in a thin or FAT Mach-O."""

    try:
        with path.open("rb") as handle:
            file_size = os.fstat(handle.fileno()).st_size
            magic = handle.read(4)
            if magic not in MACHO_MAGICS:
                return []
            if magic in {FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64}:
                endian = ">" if magic in {FAT_MAGIC, FAT_MAGIC_64} else "<"
                is_fat64 = magic in {FAT_MAGIC_64, FAT_CIGAM_64}
                count_bytes = handle.read(4)
                if len(count_bytes) != 4:
                    raise HarnessError(f"FAT Mach-O header is truncated: {path}")
                architecture_count = struct.unpack(f"{endian}I", count_bytes)[0]
                if architecture_count == 0 or architecture_count > 4096:
                    raise HarnessError(f"FAT Mach-O has an invalid architecture count: {path}")
                entry_size = 32 if is_fat64 else 20
                table_end = 8 + architecture_count * entry_size
                if table_end > file_size:
                    raise HarnessError(f"FAT Mach-O architecture table is truncated: {path}")
                table = handle.read(architecture_count * entry_size)
                slices: list[Arm64MachOSlice] = []
                ranges: list[tuple[int, int]] = []
                for index in range(architecture_count):
                    entry_offset = index * entry_size
                    if is_fat64:
                        cpu_type, cpu_subtype, offset, size, alignment, _reserved = struct.unpack_from(
                            f"{endian}iiQQII", table, entry_offset
                        )
                    else:
                        cpu_type, cpu_subtype, offset, size, alignment = struct.unpack_from(
                            f"{endian}iiIII", table, entry_offset
                        )
                    if alignment > 63 or offset < table_end or size == 0 or offset > file_size - size:
                        raise HarnessError(f"FAT Mach-O architecture {index} has an invalid range: {path}")
                    if offset % (1 << alignment) != 0:
                        raise HarnessError(f"FAT Mach-O architecture {index} is misaligned: {path}")
                    ranges.append((offset, offset + size))
                    if cpu_type == CPU_TYPE_ARM64:
                        parsed = _read_arm64_macho_slice(
                            handle,
                            path,
                            offset,
                            size,
                            cpu_subtype,
                        )
                        if parsed is None:
                            raise HarnessError(f"FAT Mach-O ARM64 architecture {index} is invalid: {path}")
                        slices.append(parsed)
                for previous, current in zip(sorted(ranges), sorted(ranges)[1:]):
                    if previous[1] > current[0]:
                        raise HarnessError(f"FAT Mach-O architecture slices overlap: {path}")
                return slices
            parsed = _read_arm64_macho_slice(handle, path, 0, file_size, None)
            return [parsed] if parsed is not None else []
    except OSError as error:
        raise HarnessError(f"cannot inspect ARM64 Mach-O {path}: {error}") from error


def stamp_arm64_x18_abi_sdk(path: Path) -> None:
    """Select XNU's public legacy x18 ABI without lowering the product floor.

    Windows ARM64 reserves x18 for the TEB. XNU clears x18 on kernel return for
    an unentitled macOS task linked with SDK 13 or newer, while retaining a
    compatibility path for older SDK stamps. The private custom-x18 entitlement
    is not redistributable, so ProtonMac pins the executable's SDK field below
    13 and leaves its macOS 14 minimum version unchanged. The caller must
    re-sign the binary after this deterministic four-byte load-command edit.
    """

    if path.is_symlink() or not path.is_file():
        raise HarnessError(f"x18 ABI host executable must be a regular file: {path}")
    try:
        with path.open("r+b") as handle:
            header = handle.read(32)
            if len(header) != 32 or header[:4] != b"\xcf\xfa\xed\xfe":
                raise HarnessError(f"x18 ABI stamping requires a thin little-endian Mach-O: {path}")
            (
                magic,
                cpu_type,
                _cpu_subtype,
                file_type,
                command_count,
                command_bytes,
                _flags,
                _reserved,
            ) = struct.unpack("<IiiIIIII", header)
            if magic != MH_MAGIC_64 or cpu_type != CPU_TYPE_ARM64 or file_type != MH_EXECUTE:
                raise HarnessError(f"x18 ABI stamping requires an ARM64 Mach-O executable: {path}")
            commands = handle.read(command_bytes)
            if len(commands) != command_bytes:
                raise HarnessError(f"x18 ABI Mach-O load commands are truncated: {path}")
            offset = 0
            build_version_offsets: list[int] = []
            for _ in range(command_count):
                if offset + 8 > len(commands):
                    raise HarnessError(f"x18 ABI Mach-O load-command header is truncated: {path}")
                command, size = struct.unpack_from("<II", commands, offset)
                if size < 8 or size % 8 != 0 or offset + size > len(commands):
                    raise HarnessError(f"x18 ABI Mach-O load command is malformed: {path}")
                if command == LC_BUILD_VERSION:
                    if size < 24:
                        raise HarnessError(f"x18 ABI LC_BUILD_VERSION is truncated: {path}")
                    platform, minimum, _sdk, tool_count = struct.unpack_from(
                        "<IIII", commands, offset + 8
                    )
                    if tool_count > (size - 24) // 8:
                        raise HarnessError(f"x18 ABI LC_BUILD_VERSION tools are truncated: {path}")
                    if platform == PLATFORM_MACOS:
                        if _decode_macho_version(minimum) != ARM64_X18_ABI_MINIMUM_MACOS:
                            raise HarnessError(
                                f"x18 ABI host executable must retain macOS "
                                f"{format_macos_version(ARM64_X18_ABI_MINIMUM_MACOS)} minimum: {path}"
                            )
                        build_version_offsets.append(32 + offset)
                offset += size
            if offset != len(commands):
                raise HarnessError(f"x18 ABI Mach-O load-command count and size disagree: {path}")
            if len(build_version_offsets) != 1:
                raise HarnessError(
                    f"x18 ABI host executable needs exactly one macOS LC_BUILD_VERSION: {path}"
                )
            handle.seek(build_version_offsets[0] + 16)
            handle.write(struct.pack("<I", _encode_macho_version(ARM64_X18_ABI_SDK)))
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as error:
        raise HarnessError(f"cannot stamp x18 ABI host executable {path}: {error}") from error

    slices = arm64_macho_slices(path)
    if len(slices) != 1:
        raise HarnessError(f"x18 ABI host executable did not remain a thin ARM64 Mach-O: {path}")
    info = slices[0]
    if (
        info.minimum_macos != ARM64_X18_ABI_MINIMUM_MACOS
        or info.sdk_macos != ARM64_X18_ABI_SDK
    ):
        raise HarnessError(f"x18 ABI host executable stamp verification failed: {path}")


def validate_arm64_x18_abi_host_executables(root: Path) -> list[str]:
    """Require every Wine Mach-O entry point to select the locked x18 ABI."""

    errors: list[str] = []
    for relative in ARM64_X18_ABI_HOST_EXECUTABLES:
        path = root / relative
        if path.is_symlink() or not path.is_file():
            errors.append(f"required x18 ABI host executable is missing or not regular: {relative}")
            continue
        try:
            slices = arm64_macho_slices(path)
        except HarnessError as error:
            errors.append(str(error))
            continue
        if len(slices) != 1 or slices[0].file_type != MH_EXECUTE:
            errors.append(f"x18 ABI host executable is not one thin ARM64 executable: {relative}")
            continue
        info = slices[0]
        if info.minimum_macos != ARM64_X18_ABI_MINIMUM_MACOS:
            actual = (
                format_macos_version(info.minimum_macos)
                if info.minimum_macos is not None
                else "missing"
            )
            errors.append(
                f"x18 ABI host executable {relative} has macOS minimum {actual}, expected "
                f"{format_macos_version(ARM64_X18_ABI_MINIMUM_MACOS)}"
            )
        if info.sdk_macos != ARM64_X18_ABI_SDK:
            actual = format_macos_version(info.sdk_macos) if info.sdk_macos is not None else "missing"
            errors.append(
                f"x18 ABI host executable {relative} has SDK {actual}, expected "
                f"{format_macos_version(ARM64_X18_ABI_SDK)}"
            )
    return errors


def arm64_macho_execute_pagezero_size(path: Path) -> int | None:
    """Return the smallest __PAGEZERO among all ARM64 executable slices.

    Dylibs and non-ARM64 images return ``None``. FAT32, FAT64, ARM64 and ARM64e
    slices are validated; malformed or uninspectable ARM64 slices fail closed.
    """

    sizes = [
        slice_info.pagezero_size
        for slice_info in arm64_macho_slices(path)
        if slice_info.file_type == MH_EXECUTE and slice_info.pagezero_size is not None
    ]
    return min(sizes) if sizes else None


def describe_file(path: Path) -> str:
    result = subprocess.run(
        ["/usr/bin/file", "-b", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else result.stderr.strip()


def pe_machine(path: Path) -> int | None:
    try:
        with path.open("rb") as handle:
            if handle.read(2) != b"MZ":
                return None
            handle.seek(0x3C)
            offset_bytes = handle.read(4)
            if len(offset_bytes) != 4:
                return None
            offset = struct.unpack("<I", offset_bytes)[0]
            handle.seek(offset)
            if handle.read(4) != b"PE\0\0":
                return None
            machine_bytes = handle.read(2)
            return struct.unpack("<H", machine_bytes)[0] if len(machine_bytes) == 2 else None
    except OSError:
        return None


def pe_section_names(path: Path) -> set[str]:
    """Return COFF section names from a PE file without external tooling."""
    try:
        with path.open("rb") as handle:
            if handle.read(2) != b"MZ":
                return set()
            handle.seek(0x3C)
            offset_bytes = handle.read(4)
            if len(offset_bytes) != 4:
                return set()
            pe_offset = struct.unpack("<I", offset_bytes)[0]
            handle.seek(pe_offset)
            if handle.read(4) != b"PE\0\0":
                return set()
            coff = handle.read(20)
            if len(coff) != 20:
                return set()
            section_count = struct.unpack_from("<H", coff, 2)[0]
            optional_size = struct.unpack_from("<H", coff, 16)[0]
            handle.seek(pe_offset + 4 + 20 + optional_size)
            names: set[str] = set()
            for _ in range(section_count):
                header = handle.read(40)
                if len(header) != 40:
                    return set()
                names.add(header[:8].split(b"\0", 1)[0].decode("ascii", errors="replace"))
            return names
    except OSError:
        return set()


def pe_image_layout(path: Path) -> dict[str, Any] | None:
    """Return the PE alignment and section layout without external tooling."""

    try:
        with path.open("rb") as handle:
            if handle.read(2) != b"MZ":
                return None
            handle.seek(0x3C)
            offset_bytes = handle.read(4)
            if len(offset_bytes) != 4:
                return None
            pe_offset = struct.unpack("<I", offset_bytes)[0]
            handle.seek(pe_offset)
            if handle.read(4) != b"PE\0\0":
                return None
            coff = handle.read(20)
            if len(coff) != 20:
                return None
            section_count = struct.unpack_from("<H", coff, 2)[0]
            optional_size = struct.unpack_from("<H", coff, 16)[0]
            optional = handle.read(optional_size)
            if len(optional) != optional_size or optional_size < 40:
                return None
            magic = struct.unpack_from("<H", optional, 0)[0]
            if magic not in {0x10B, 0x20B}:
                return None
            sections: list[dict[str, Any]] = []
            for _ in range(section_count):
                header = handle.read(40)
                if len(header) != 40:
                    return None
                sections.append(
                    {
                        "name": header[:8]
                        .split(b"\0", 1)[0]
                        .decode("ascii", errors="replace"),
                        "virtualAddress": struct.unpack_from("<I", header, 12)[0],
                        "rawSize": struct.unpack_from("<I", header, 16)[0],
                        "rawOffset": struct.unpack_from("<I", header, 20)[0],
                    }
                )
            return {
                "optionalMagic": magic,
                "sectionAlignment": struct.unpack_from("<I", optional, 32)[0],
                "fileAlignment": struct.unpack_from("<I", optional, 36)[0],
                "sections": sections,
            }
    except (OSError, struct.error):
        return None


def wow64_cpu_pe_layout_errors(path: Path) -> list[str]:
    """Require a file-backed native PE layout safe on Darwin's 16 KiB pages."""

    layout = pe_image_layout(path)
    if layout is None:
        return ["libwow64fex.dll has an invalid PE layout"]
    errors: list[str] = []
    if layout["sectionAlignment"] != 0x10000:
        errors.append("libwow64fex.dll section alignment is not 64 KiB")
    if layout["fileAlignment"] != 0x10000:
        errors.append("libwow64fex.dll file alignment is not 64 KiB")
    for section in layout["sections"]:
        name = section["name"] or "<unnamed>"
        if section["virtualAddress"] % 0x4000:
            errors.append(
                f"libwow64fex.dll section {name} RVA is not 16 KiB aligned"
            )
        if section["rawSize"] and section["rawOffset"] % 0x4000:
            errors.append(
                f"libwow64fex.dll section {name} raw offset is not 16 KiB aligned"
            )
    return errors


def effective_pe_machine(path: Path) -> int | None:
    """Interpret Wine ARM64X/ARM64EC hybrid metadata, not only raw COFF.

    Wine's ARM64X post-processing retains a raw ARM64 machine for ARM64X and
    a raw AMD64 machine for ARM64EC, then adds `.a64xrm`. LLVM reports the
    effective hybrid architecture from that pair.
    """
    raw = pe_machine(path)
    if ".a64xrm" not in pe_section_names(path):
        return raw
    if raw == PE_MACHINE_ARM64:
        return PE_MACHINE_ARM64X
    if raw == PE_MACHINE_X86_64:
        return PE_MACHINE_ARM64EC
    return raw


def verify_checksum_manifest(root: Path) -> list[str]:
    """Verify complete immutable-tree coverage, including root metadata."""
    errors: list[str] = []
    manifest = root / "CHECKSUMS.sha256"
    if not manifest.is_file() or manifest.is_symlink():
        return ["CHECKSUMS.sha256 is missing or not a regular file"]
    declared: dict[str, str] = {}
    try:
        lines = manifest.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        return [f"cannot read CHECKSUMS.sha256: {error}"]
    for index, line in enumerate(lines, 1):
        if len(line) < 67 or not SHA256_RE.fullmatch(line[:64]) or line[64:66] != "  ":
            errors.append(f"invalid CHECKSUMS.sha256 line {index}")
            continue
        relative = line[66:]
        try:
            _require_relative_path(relative, f"CHECKSUMS.sha256 line {index}")
        except HarnessError as error:
            errors.append(str(error))
            continue
        if relative in declared:
            errors.append(f"duplicate checksum path: {relative}")
        declared[relative] = line[:64]
    actual_files = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file() and not path.is_symlink() and path != manifest
    }
    missing = sorted(actual_files - set(declared))
    extra = sorted(set(declared) - actual_files)
    if missing:
        errors.append(f"checksum manifest omits: {', '.join(missing)}")
    if extra:
        errors.append(f"checksum manifest names missing files: {', '.join(extra)}")
    for relative in sorted(actual_files & set(declared)):
        if sha256_file(root / relative) != declared[relative]:
            errors.append(f"checksum mismatch: {relative}")
    return errors


def write_checksum_manifest(root: Path) -> None:
    """Write complete immutable-tree checksums, excluding the checksum file itself."""
    checksum_path = root / "CHECKSUMS.sha256"
    lines = []
    for path in sorted(root.rglob("*"), key=lambda value: value.as_posix()):
        if path.is_file() and not path.is_symlink() and path != checksum_path:
            relative = path.relative_to(root).as_posix()
            if "\n" in relative:
                raise HarnessError(f"newline in runtime path is not supported: {relative!r}")
            lines.append(f"{sha256_file(path)}  {relative}")
    checksum_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def read_entitlements(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    result = subprocess.run(
        ["/usr/bin/codesign", "-d", "--entitlements", ":-", str(path)],
        capture_output=True,
        check=False,
    )
    combined = result.stdout + result.stderr
    start = combined.find(b"<?xml")
    end_marker = b"</plist>"
    end = combined.find(end_marker, start)
    if start < 0 or end < 0:
        # A valid signature with no entitlement blob is the exact empty
        # entitlement set. Current codesign exits zero and prints only its
        # Executable= line in this case; requiring an XML plist would reject
        # every correctly signed non-JIT runtime library.
        if result.returncode == 0 and b"Executable=" in combined:
            return {}, None
        detail = combined.decode("utf-8", errors="replace").strip()
        return None, detail or "codesign returned no entitlement plist"
    try:
        value = plistlib.loads(combined[start : end + len(end_marker)])
    except Exception as error:  # plistlib has several format exceptions.
        return None, f"cannot decode codesign entitlements: {error}"
    if not isinstance(value, dict):
        return None, "entitlements are not a dictionary"
    return value, None


def codesign_verify(path: Path) -> str | None:
    result = subprocess.run(
        ["/usr/bin/codesign", "--verify", "--strict", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode == 0:
        return None
    return (result.stderr or result.stdout).strip() or "codesign verification failed"


def codesign_team_identifier(path: Path) -> str | None:
    result = subprocess.run(
        ["/usr/bin/codesign", "-d", "--verbose=4", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    for line in (result.stdout + result.stderr).splitlines():
        if line.startswith("TeamIdentifier="):
            value = line.split("=", 1)[1]
            return value if value and value != "not set" else None
    return None


def validate_dxmt_bundle(manifest_path: Path) -> dict[str, Any]:
    result: dict[str, Any] = {"manifest": str(manifest_path), "errors": [], "components": []}
    try:
        document = load_json(manifest_path)
    except HarnessError as error:
        return {**result, "ok": False, "errors": [str(error)]}
    for key, expected in {
        "schemaVersion": 1,
        "rendererID": "dxmt",
        "peArchitecture": "arm64ec",
        "nativeBridgeArchitecture": "arm64",
    }.items():
        if document.get(key) != expected:
            result["errors"].append(f"{key} must equal {expected!r}")
    if document.get("apiRange") != {"minimum": 10, "maximum": 11}:
        result["errors"].append("apiRange must equal {'minimum': 10, 'maximum': 11}")
    version = document.get("version")
    if (
        not isinstance(version, str)
        or not version
        or version in {".", ".."}
        or "/" in version
        or "\\" in version
    ):
        result["errors"].append("version must be a safe non-empty string")
    family = document.get("componentFamily")
    if not isinstance(family, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", family):
        result["errors"].append("componentFamily must be a safe identifier")
    elif isinstance(version, str) and family != f"dxmt-{version}":
        result["errors"].append("componentFamily must equal dxmt-<version>")
    components = document.get("components")
    if not isinstance(components, list):
        result["errors"].append("components must be an array")
        result["ok"] = False
        return result
    components_by_name = {
        str(item.get("name", "")).lower(): item
        for item in components
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    }
    pe_names = {
        name for name, item in components_by_name.items() if item.get("role") == "pe-dll"
    }
    missing = sorted(REQUIRED_DXMT_PE_NAMES - pe_names)
    if missing:
        result["errors"].append(f"missing required DXMT PE components: {', '.join(missing)}")
    for name, (expected_role, expected_relative) in DXMT_COMPONENT_LAYOUT.items():
        item = components_by_name.get(name)
        if item is None:
            if name == "winemetal.so":
                result["errors"].append(
                    "bundle must include native bridge wine/aarch64-unix/winemetal.so"
                )
            continue
        if item.get("role") != expected_role:
            result["errors"].append(
                f"DXMT component {name} role must equal {expected_role!r}"
            )
        if item.get("relativePath") != expected_relative:
            result["errors"].append(
                f"DXMT component {name} must use {expected_relative}"
            )
    bundle_root = manifest_path.parent.resolve()
    seen_names: set[str] = set()
    seen_paths: set[str] = set()
    for item in components:
        if not isinstance(item, dict):
            result["errors"].append("component entries must be objects")
            continue
        role = item.get("role")
        name = item.get("name")
        if not isinstance(name, str) or not name or "/" in name or "\\" in name:
            result["errors"].append("component name must be a safe non-empty basename")
            continue
        if name.lower() in seen_names:
            result["errors"].append(f"duplicate component name: {name}")
        seen_names.add(name.lower())
        if role not in {"pe-dll", "native-bridge", "native-converter", "support"}:
            result["errors"].append(f"component {name} has invalid role {role!r}")
        if item.get("family") != family:
            result["errors"].append(f"component {name} does not belong to {family}")
        try:
            relative = _require_relative_path(item.get("relativePath"), f"component {name} relativePath")
        except HarnessError as error:
            result["errors"].append(str(error))
            continue
        if relative.lower() in seen_paths:
            result["errors"].append(f"duplicate component path: {relative}")
        seen_paths.add(relative.lower())
        component = (bundle_root / relative).resolve()
        entry: dict[str, Any] = {"name": name, "role": role, "relativePath": relative}
        if not _is_relative_to(component, bundle_root):
            result["errors"].append(f"component {name} escapes the bundle root")
        elif not component.is_file():
            result["errors"].append(f"component {name} is missing: {relative}")
        else:
            actual_sha = sha256_file(component)
            entry["sha256"] = actual_sha
            if item.get("sha256") != actual_sha:
                result["errors"].append(f"component {name} checksum mismatch")
            if role in {"native-bridge", "native-converter"} or (
                role == "support" and name.lower().endswith(".dylib")
            ):
                description = describe_file(component)
                entry["fileDescription"] = description
                if "Mach-O" not in description or not re.search(r"\barm64e?\b", description):
                    result["errors"].append(f"component {name} must contain an ARM64 Mach-O slice")
            elif role == "pe-dll":
                machine = effective_pe_machine(component)
                entry["peMachine"] = f"0x{machine:04x}" if machine is not None else None
                if machine != PE_MACHINE_ARM64EC:
                    result["errors"].append(f"component {name} is not an ARM64EC PE file")
        result["components"].append(entry)
    result["ok"] = not result["errors"]
    return result


def validated_dxmt_launch_paths(runtime: Path) -> dict[str, Any]:
    """Return loader paths owned by one fully revalidated DXMT bundle.

    The graphics gate calls this immediately before exec.  Fixed component
    locations make ``WINEDLLPATH`` deterministic and prevent Wine from
    satisfying one member of the D3D family from a loose runtime or bottle
    copy.  Symlinks are rejected at this launch boundary so an otherwise
    checksummed manifest cannot be retargeted between validation and use.
    """

    runtime_root = runtime.expanduser().resolve()
    bundle_root = runtime_root / DXMT_BUNDLE_RELATIVE_PATH
    manifest = bundle_root / "RendererBundle.json"
    validation = validate_dxmt_bundle(manifest)
    if not validation["ok"]:
        raise HarnessError(
            "graphics launch requires a valid atomic DXMT bundle: "
            + "; ".join(validation["errors"])
        )
    if bundle_root.is_symlink() or manifest.is_symlink():
        raise HarnessError("graphics launch refuses a symlinked DXMT bundle or manifest")
    if manifest.stat().st_nlink != 1:
        raise HarnessError("graphics launch refuses a hard-linked DXMT manifest")
    try:
        if bundle_root.resolve(strict=True) != bundle_root:
            raise HarnessError("graphics launch refuses symlinks inside the DXMT bundle path")
    except OSError as error:
        raise HarnessError(f"cannot resolve DXMT bundle path: {error}") from error

    document = load_json(manifest)
    components = {
        item["name"].lower(): item
        for item in document["components"]
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    }
    for name, (_, expected_relative) in DXMT_COMPONENT_LAYOUT.items():
        item = components.get(name)
        if item is None and name in DXMT_OPTIONAL_COMPONENTS:
            continue
        if item is None:
            raise HarnessError(f"graphics launch is missing DXMT component {name}")
        component = bundle_root / expected_relative
        if item.get("relativePath") != expected_relative:
            raise HarnessError(
                f"graphics launch refuses noncanonical DXMT path for {name}"
            )
        if component.is_symlink():
            raise HarnessError(f"graphics launch refuses symlinked DXMT component {name}")
        if component.stat().st_nlink != 1:
            raise HarnessError(f"graphics launch refuses hard-linked DXMT component {name}")
        try:
            if component.resolve(strict=True) != component:
                raise HarnessError(
                    f"graphics launch refuses symlinks in the DXMT path for {name}"
                )
        except OSError as error:
            raise HarnessError(f"cannot resolve DXMT component {name}: {error}") from error

    # Installed Wine's dll_dir is always searched before WINEDLLPATH.  A
    # graphics candidate therefore cannot retain another copy of any selected
    # renderer component in that directory; otherwise Wine silently wins with
    # the loose copy before it reaches the checksummed bundle.
    pe_names = {
        name for name, (role, _) in DXMT_COMPONENT_LAYOUT.items() if role == "pe-dll"
    }
    conflict_searches = (
        (runtime_root / DXMT_DEFAULT_PE_RELATIVE_PATH, pe_names),
        (runtime_root / DXMT_DEFAULT_UNIX_RELATIVE_PATH, DXMT_DEFAULT_UNIX_NAMES),
    )
    for directory, names in conflict_searches:
        if directory.is_symlink():
            raise HarnessError(f"graphics launch refuses symlinked Wine DLL directory: {directory}")
        try:
            conflicts = [
                entry for entry in directory.iterdir() if entry.name.lower() in names
            ]
        except FileNotFoundError:
            conflicts = []
        except OSError as error:
            raise HarnessError(f"cannot inspect default Wine DLL directory: {error}") from error
        if conflicts:
            conflict = sorted(conflicts, key=lambda path: path.name.lower())[0]
            raise HarnessError(
                "graphics launch refuses a default Wine renderer that shadows the "
                f"DXMT bundle: {conflict.relative_to(runtime_root)}"
            )

    wine_directory = bundle_root / "wine"
    pe_directory = wine_directory / "aarch64-windows"
    native_directory = wine_directory / "aarch64-unix"
    for label, directory in {
        "DXMT Wine directory": wine_directory,
        "DXMT PE directory": pe_directory,
        "DXMT native bridge directory": native_directory,
    }.items():
        if not directory.is_dir() or directory.is_symlink():
            raise HarnessError(f"{label} must be a regular directory")
        if ":" in str(directory) or "\0" in str(directory):
            raise HarnessError(f"{label} cannot be represented in a loader search path")

    return {
        "bundle": bundle_root,
        "wine": wine_directory,
        "pe": pe_directory,
        "native": native_directory,
        "componentSha256": {
            name: components[name]["sha256"]
            for name in DXMT_COMPONENT_LAYOUT
            if name in components
        },
    }


def _dxmt_signing_source_artifacts(build_evidence: dict[str, Any]) -> list[dict[str, Any]]:
    """Resolve the three signed Mach-O preimages from DXMT build evidence."""

    if (
        build_evidence.get("schemaVersion") != 1
        or build_evidence.get("kind") != "protonmac-dxmt-build-evidence"
    ):
        raise HarnessError("DXMT signing preimages require valid DXMT build evidence")
    build_artifacts = build_evidence.get("artifacts")
    wine_provider = build_evidence.get("wineProvider")
    if not isinstance(build_artifacts, list) or not isinstance(wine_provider, dict):
        raise HarnessError("DXMT build evidence is missing signing preimages")

    resolved: list[dict[str, Any]] = []
    for role, location, source_relative, candidate_relative in DXMT_SIGNING_TRANSFORMATION_LAYOUT:
        if location == "artifacts":
            matches = [
                item
                for item in build_artifacts
                if isinstance(item, dict) and item.get("relativePath") == source_relative
            ]
            if len(matches) != 1:
                raise HarnessError(
                    f"DXMT build evidence must contain exactly one signing preimage for {role}"
                )
            source = matches[0]
            if source.get("role") != role:
                raise HarnessError(f"DXMT build evidence {role} role is invalid")
        else:
            _, provider_name = location.split(".", 1)
            source = wine_provider.get(provider_name)
            if not isinstance(source, dict):
                raise HarnessError(f"DXMT build evidence is missing {location}")
        if (
            source.get("architecture") != "arm64"
            or source.get("relativePath") != source_relative
            or not isinstance(source.get("sha256"), str)
            or not SHA256_RE.fullmatch(source["sha256"])
            or not isinstance(source.get("size"), int)
            or source["size"] <= 0
        ):
            raise HarnessError(f"DXMT build evidence signing preimage {location} is invalid")
        resolved.append(
            {
                "architecture": "arm64",
                "candidateRelativePath": candidate_relative,
                "preSigning": {
                    "evidenceLocation": location,
                    "relativePath": source_relative,
                    "sha256": source["sha256"],
                    "size": source["size"],
                },
                "role": role,
            }
        )
    return resolved


def validate_dxmt_signing_transformation(
    runtime: Path,
    manifest: dict[str, Any],
) -> list[str]:
    """Bind build-time Mach-O hashes to the exact post-codesign candidate files."""

    root = runtime.expanduser().resolve()
    errors: list[str] = []
    provenance = manifest.get("provenance")
    signing = manifest.get("signing")
    if not isinstance(provenance, dict) or not isinstance(signing, dict):
        return ["DXMT signing transformation requires manifest provenance and signing objects"]

    embedded: dict[str, Path] = {}
    for key in ("dxmtBuildEvidenceFile", "dxmtSigningEvidenceFile"):
        value = provenance.get(key)
        if not isinstance(value, str) or not value:
            errors.append(f"provenance.{key} must name an embedded regular file")
            continue
        relative = Path(value)
        candidate = root / relative
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            errors.append(f"provenance.{key} is missing")
            continue
        if (
            relative.is_absolute()
            or ".." in relative.parts
            or candidate.is_symlink()
            or not resolved.is_file()
            or not _is_relative_to(resolved, root)
        ):
            errors.append(f"provenance.{key} is unsafe")
            continue
        embedded[key] = resolved
    if errors:
        return errors

    build_path = embedded["dxmtBuildEvidenceFile"]
    evidence_path = embedded["dxmtSigningEvidenceFile"]
    for key, path in (
        ("dxmtBuildEvidenceSha256", build_path),
        ("dxmtSigningEvidenceSha256", evidence_path),
    ):
        if provenance.get(key) != sha256_file(path):
            errors.append(f"runtime provenance checksum mismatch: {key}")
    try:
        build_evidence = load_json(build_path)
        evidence = load_json(evidence_path)
        preimages = _dxmt_signing_source_artifacts(build_evidence)
    except HarnessError as error:
        errors.append(str(error))
        return errors

    if set(evidence) != {
        "artifactTransformationSetSha256",
        "artifacts",
        "buildEvidence",
        "kind",
        "schemaVersion",
        "signing",
    }:
        errors.append("DXMT signing transformation has an invalid top-level contract")
    if evidence.get("schemaVersion") != 1:
        errors.append("DXMT signing transformation schemaVersion must be 1")
    if evidence.get("kind") != "protonmac-dxmt-signing-transformation":
        errors.append("DXMT signing transformation kind is invalid")
    expected_build_link = {
        "relativePath": provenance.get("dxmtBuildEvidenceFile"),
        "sha256": sha256_file(build_path),
    }
    if evidence.get("buildEvidence") != expected_build_link:
        errors.append("DXMT signing transformation does not bind its build evidence")
    expected_signing = {
        "force": True,
        "hardenedRuntime": True,
        "identity": signing.get("identity"),
        "options": ["runtime"],
        "timestampRequested": signing.get("timestampRequested"),
        "tool": "/usr/bin/codesign",
    }
    if evidence.get("signing") != expected_signing:
        errors.append("DXMT signing transformation does not match the runtime signing contract")

    expected_artifacts: list[dict[str, Any]] = []
    for preimage in preimages:
        relative = Path(preimage["candidateRelativePath"])
        candidate = root / relative
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            errors.append(
                "DXMT signed artifact is missing: " + preimage["candidateRelativePath"]
            )
            continue
        if (
            relative.is_absolute()
            or ".." in relative.parts
            or candidate.is_symlink()
            or not resolved.is_file()
            or not _is_relative_to(resolved, root)
        ):
            errors.append(
                "DXMT signed artifact is unsafe: " + preimage["candidateRelativePath"]
            )
            continue
        if not _has_macho_magic(resolved):
            errors.append(
                "DXMT signed artifact is not Mach-O: " + preimage["candidateRelativePath"]
            )
        post_signing = {
            "sha256": sha256_file(resolved),
            "size": resolved.stat().st_size,
        }
        expected_artifacts.append(
            {
                **preimage,
                "contentChanged": (
                    preimage["preSigning"]["sha256"] != post_signing["sha256"]
                    or preimage["preSigning"]["size"] != post_signing["size"]
                ),
                "postSigning": post_signing,
            }
        )
    actual_artifacts = evidence.get("artifacts")
    if actual_artifacts != expected_artifacts:
        errors.append(
            "DXMT signing transformation artifact preimages/postimages do not match the runtime"
        )
    canonical = json.dumps(
        expected_artifacts,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    if evidence.get("artifactTransformationSetSha256") != hashlib.sha256(canonical).hexdigest():
        errors.append("DXMT signing transformation set checksum is invalid")
    return errors


def validate_native_dependency_bundle(
    runtime: Path,
    manifest: dict[str, Any],
) -> list[str]:
    """Validate the installed FreeType/libpng closure without external paths."""

    errors = _validate_native_dependency_bundle_manifest(manifest)
    bundle = manifest.get("nativeDependencyBundle")
    if not isinstance(bundle, dict):
        return errors or ["nativeDependencyBundle is missing"]
    root = runtime.expanduser().resolve()

    def regular(relative: str, label: str) -> Path | None:
        try:
            relative = _require_relative_path(relative, label)
            path = root / relative
            resolved = path.resolve(strict=True)
        except (HarnessError, OSError) as error:
            errors.append(f"{label} is missing or unsafe: {error}")
            return None
        if (
            path.is_symlink()
            or not path.is_file()
            or not _is_relative_to(resolved, root)
            or path.stat().st_nlink != 1
            or path.stat().st_mode & 0o222
        ):
            errors.append(
                f"{label} must be an immutable regular non-linked file inside the runtime"
            )
            return None
        return path

    lock_path = regular(
        str(bundle.get("lockRelativePath", "")),
        "native dependency lock",
    )
    evidence_path = regular(
        str(bundle.get("evidenceRelativePath", "")),
        "native dependency evidence",
    )
    if lock_path is not None and sha256_file(lock_path) != NATIVE_DEPENDENCY_LOCK_SHA256:
        errors.append("native dependency embedded lock checksum mismatch")
    if evidence_path is not None:
        evidence_sha = sha256_file(evidence_path)
        if evidence_sha != bundle.get("evidenceSha256"):
            errors.append("native dependency evidence checksum mismatch")
        try:
            evidence = load_json(evidence_path)
        except HarnessError as error:
            errors.append(str(error))
        else:
            identity = {
                "schemaVersion": evidence.get("schemaVersion"),
                "kind": evidence.get("kind"),
                "stage": evidence.get("stage"),
                "deployable": evidence.get("deployable"),
            }
            if identity != {
                "schemaVersion": 1,
                "kind": "protonmac-wine-build-dependency-evidence",
                "stage": "build-input",
                "deployable": False,
            }:
                errors.append("native dependency evidence identity is invalid")
            if evidence.get("lock") != {
                "relativePath": Path(NATIVE_DEPENDENCY_LOCK_RELATIVE_PATH).name,
                "sha256": NATIVE_DEPENDENCY_LOCK_SHA256,
            }:
                errors.append("native dependency evidence is not bound to the embedded lock")
            rows = evidence.get("runtimeTransformations")
            component_names = {
                "libpng16.16.dylib": "libpng",
                "libfreetype.6.dylib": "freetype",
            }
            if not isinstance(rows, list) or len(rows) != len(component_names):
                errors.append("native dependency runtime transformations are incomplete")
            else:
                by_component = {
                    row.get("component"): row for row in rows if isinstance(row, dict)
                }
                if set(by_component) != set(component_names.values()):
                    errors.append("native dependency runtime transformations are incomplete")
                else:
                    for component in bundle.get("components", []):
                        if not isinstance(component, dict) or component.get("name") not in component_names:
                            continue
                        post = by_component[component_names[component["name"]]].get("postRewrite")
                        if not isinstance(post, dict) or (
                            post.get("architecture") != component.get("architecture")
                            or post.get("sha256") != component.get("sourceSha256", component.get("sha256"))
                            or post.get("installName") != component.get("installName")
                            or post.get("dependencies") != component.get("dependencies")
                        ):
                            errors.append(
                                f"native dependency post-rewrite metadata differs: {component['name']}"
                            )

    provenance_directory = root / Path(NATIVE_DEPENDENCY_LOCK_RELATIVE_PATH).parent
    if provenance_directory.is_symlink() or not provenance_directory.is_dir():
        errors.append("native dependency provenance directory is missing or unsafe")
    else:
        expected = {
            root / NATIVE_DEPENDENCY_LOCK_RELATIVE_PATH,
            root / NATIVE_DEPENDENCY_EVIDENCE_RELATIVE_PATH,
        }
        if set(provenance_directory.iterdir()) != expected:
            errors.append("native dependency provenance directory contains unexpected entries")
        if provenance_directory.stat().st_mode & 0o222:
            errors.append("native dependency provenance directory is writable")

    components = bundle.get("components")
    if not isinstance(components, list):
        return errors
    for component in components:
        if not isinstance(component, dict) or not isinstance(component.get("name"), str):
            continue
        name = component["name"]
        path = regular(
            str(component.get("relativePath", "")),
            f"native dependency component {name}",
        )
        if path is None:
            continue
        if sha256_file(path) != component.get("sha256"):
            errors.append(f"native dependency component checksum mismatch: {name}")
        try:
            slices = arm64_macho_slices(path)
        except HarnessError as error:
            errors.append(f"native dependency component {name} is not ARM64 Mach-O: {error}")
            continue
        if (
            len(slices) != 1
            or slices[0].file_type != 6
            or slices[0].minimum_macos != (14, 0, 0)
            or slices[0].sdk_macos != NATIVE_DEPENDENCY_SDK_MACOS
        ):
            errors.append(
                f"native dependency component {name} is not a thin ARM64 macOS 14 "
                f"SDK {NATIVE_DEPENDENCY_SDK_VERSION} dylib"
            )
        signature_error = codesign_verify(path)
        if signature_error:
            errors.append(
                f"native dependency component {name} has an invalid code signature: "
                + signature_error
            )
        identifier = subprocess.run(
            ["/usr/bin/otool", "-D", str(path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if identifier.returncode != 0:
            errors.append(f"cannot read native dependency install name: {name}")
        else:
            identifiers = [line.strip() for line in identifier.stdout.splitlines()[1:] if line.strip()]
            if identifiers != [component.get("installName")]:
                errors.append(f"native dependency install name mismatch: {name}")
        linked = subprocess.run(
            ["/usr/bin/otool", "-L", str(path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if linked.returncode != 0:
            errors.append(f"cannot read native dependency links: {name}")
        else:
            install_name = component.get("installName")
            dependencies = sorted(
                item
                for item in (
                    line.strip().split(" (compatibility version", 1)[0]
                    for line in linked.stdout.splitlines()[1:]
                )
                if item and item != install_name
            )
            if dependencies != component.get("dependencies"):
                errors.append(f"native dependency link closure mismatch: {name}")
    return errors


def validate_native_tls_bundle(runtime: Path, manifest: dict[str, Any]) -> list[str]:
    """Validate the installed, locked GnuTLS closure in an isolated runtime."""

    errors = _validate_native_tls_bundle_manifest(manifest)
    bundle = manifest.get("nativeTLSBundle")
    if not isinstance(bundle, dict):
        return errors or ["nativeTLSBundle is missing"]
    root = runtime.expanduser().resolve()

    def regular(relative: str, label: str) -> Path | None:
        try:
            path = root / _require_relative_path(relative, label)
            resolved = path.resolve(strict=True)
        except (HarnessError, OSError) as error:
            errors.append(f"{label} is missing or unsafe: {error}")
            return None
        if (path.is_symlink() or not path.is_file() or not _is_relative_to(resolved, root)
                or path.stat().st_nlink != 1 or path.stat().st_mode & 0o222):
            errors.append(f"{label} must be an immutable regular non-linked file inside the runtime")
            return None
        return path

    lock_path = regular(str(bundle.get("lockRelativePath", "")), "native TLS lock")
    evidence_path = regular(str(bundle.get("evidenceRelativePath", "")), "native TLS evidence")
    if lock_path is not None and sha256_file(lock_path) != NATIVE_TLS_LOCK_SHA256:
        errors.append("native TLS embedded lock checksum mismatch")
    evidence: dict[str, Any] | None = None
    if evidence_path is not None:
        if sha256_file(evidence_path) != bundle.get("evidenceSha256"):
            errors.append("native TLS evidence checksum mismatch")
        try:
            evidence = load_json(evidence_path)
        except HarnessError as error:
            errors.append(str(error))
    provenance_directory = root / Path(NATIVE_TLS_LOCK_RELATIVE_PATH).parent
    signature_names = {filename for filename, _ in NATIVE_TLS_SIGNATURES.values()}
    if provenance_directory.is_symlink() or not provenance_directory.is_dir():
        errors.append("native TLS provenance directory is missing or unsafe")
    else:
        expected = {root / NATIVE_TLS_LOCK_RELATIVE_PATH, root / NATIVE_TLS_EVIDENCE_RELATIVE_PATH,
                    provenance_directory / "signatures"}
        if set(provenance_directory.iterdir()) != expected or provenance_directory.stat().st_mode & 0o222:
            errors.append("native TLS provenance directory contains unexpected or writable entries")
        signatures = provenance_directory / "signatures"
        if signatures.is_symlink() or not signatures.is_dir() or signatures.stat().st_mode & 0o222:
            errors.append("native TLS signatures directory is missing, unsafe, or writable")
        elif {path.name for path in signatures.iterdir()} != signature_names:
            errors.append("native TLS signatures directory differs from lock")
        else:
            for component, (filename, expected_sha) in NATIVE_TLS_SIGNATURES.items():
                signature_path = regular(
                    str(Path(NATIVE_TLS_LOCK_RELATIVE_PATH).parent / "signatures" / filename),
                    f"native TLS signature {component}",
                )
                if signature_path is not None and sha256_file(signature_path) != expected_sha:
                    errors.append(f"native TLS signature checksum mismatch: {component}")
    if evidence is not None:
        required_evidence_keys = {
            "schemaVersion", "kind", "stage", "deployable", "lock", "sources",
            "signatures", "licenses", "toolchain", "buildContract",
            "runtimeTransformations", "runtimeTransformationSha256", "prefixManifest",
        }
        if set(evidence) != required_evidence_keys:
            errors.append("native TLS evidence fields differ from schema version 1")
        identity = {key: evidence.get(key) for key in ("schemaVersion", "kind", "stage", "deployable")}
        if identity != {"schemaVersion": 1, "kind": "protonmac-wine-tls-dependency-evidence", "stage": "build-input", "deployable": False}:
            errors.append("native TLS evidence identity is invalid")
        if evidence.get("lock") != {"relativePath": Path(NATIVE_TLS_LOCK_RELATIVE_PATH).name, "sha256": NATIVE_TLS_LOCK_SHA256}:
            errors.append("native TLS evidence is not bound to the embedded lock")
        rows = evidence.get("runtimeTransformations")
        digest = hashlib.sha256(json.dumps(rows, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode()).hexdigest() if isinstance(rows, list) else None
        if not isinstance(rows, list) or evidence.get("runtimeTransformationSha256") != digest:
            errors.append("native TLS runtime transformation digest differs")
        elif {row.get("component") for row in rows if isinstance(row, dict)} != {
            "gmp", "gnutls", "hogweed", "idn2", "nettle", "tasn1", "unistring"
        } or len(rows) != 7:
            errors.append("native TLS runtime transformations are incomplete")
        elif any(
            not isinstance(row, dict)
            or set(row) != {"component", "preRewrite", "postRewrite", "signature"}
            or not isinstance(row.get("preRewrite"), dict)
            or not isinstance(row.get("postRewrite"), dict)
            for row in rows
        ):
            errors.append("native TLS runtime transformation records differ from schema")
        else:
            artifact_names = {
                "gmp": "libgmp.10.dylib",
                "gnutls": "libgnutls.30.dylib",
                "hogweed": "libhogweed.7.dylib",
                "idn2": "libidn2.0.dylib",
                "nettle": "libnettle.9.dylib",
                "tasn1": "libtasn1.6.dylib",
                "unistring": "libunistring.5.dylib",
            }
            metadata_keys = {
                "architecture", "minimumMacOS", "sdkMacOS", "installName",
                "dependencies", "sha256",
            }
            for row in rows:
                component = NATIVE_TLS_COMPONENTS[artifact_names[row["component"]]]
                expected_post = {
                    "architecture": "arm64",
                    "minimumMacOS": "14.0.0",
                    "sdkMacOS": f"{NATIVE_DEPENDENCY_SDK_VERSION}.0",
                    "installName": component["installName"],
                    "dependencies": component["dependencies"],
                    "sha256": component.get("sourceSha256", component["sha256"]),
                }
                signature = row["signature"]
                if set(row["preRewrite"]) != metadata_keys:
                    errors.append(
                        f"native TLS pre-rewrite metadata differs: {row['component']}"
                    )
                if row["postRewrite"] != expected_post:
                    errors.append(
                        f"native TLS post-rewrite metadata differs: {row['component']}"
                    )
                if (
                    not isinstance(signature, dict)
                    or set(signature) != {"kind", "timestamp", "cdhash"}
                    or signature.get("kind") != "adhoc"
                    or signature.get("timestamp") is not False
                    or not isinstance(signature.get("cdhash"), str)
                    or not re.fullmatch(r"[0-9a-f]+", signature["cdhash"])
                ):
                    errors.append(
                        f"native TLS transformation signature differs: {row['component']}"
                    )
        expected_signatures = {
            name: {"filename": filename, "sha256": sha, "retained": True,
                   "cryptographicallyVerified": False, "reason": "no-openpgp-verifier"}
            for name, (filename, sha) in NATIVE_TLS_SIGNATURES.items()
        }
        if evidence.get("signatures") != expected_signatures:
            errors.append("native TLS detached-signature evidence is not exact and honest")

    components = bundle.get("components")
    if not isinstance(components, list):
        return errors
    for component in components:
        if not isinstance(component, dict) or not isinstance(component.get("name"), str):
            continue
        name = component["name"]
        path = regular(str(component.get("relativePath", "")), f"native TLS component {name}")
        if path is None:
            continue
        if sha256_file(path) != component.get("sha256"):
            errors.append(f"native TLS component checksum mismatch: {name}")
        try:
            slices = arm64_macho_slices(path)
        except HarnessError as error:
            errors.append(f"native TLS component {name} is not ARM64 Mach-O: {error}")
            continue
        if len(slices) != 1 or slices[0].file_type != 6 or slices[0].minimum_macos != (14, 0, 0) or slices[0].sdk_macos != NATIVE_DEPENDENCY_SDK_MACOS:
            errors.append(f"native TLS component {name} is not a thin ARM64 macOS 14 SDK {NATIVE_DEPENDENCY_SDK_VERSION} dylib")
        signature_error = codesign_verify(path)
        if signature_error:
            errors.append(f"native TLS component {name} has an invalid code signature: {signature_error}")
        uuid_probe = subprocess.run(["/usr/bin/otool", "-l", str(path)], capture_output=True, text=True, check=False)
        uuid_match = re.search(r"^\s*uuid\s+([0-9A-Fa-f-]{36})\s*$", uuid_probe.stdout, re.MULTILINE)
        if uuid_probe.returncode != 0 or uuid_match is None or uuid_match.group(1).upper() != component.get("normalizedUUID"):
            errors.append(f"native TLS normalized UUID mismatch: {name}")
        for args, expected, error_label in ((["-D"], [component.get("installName")], "install name"), (["-L"], component.get("dependencies"), "link closure")):
            probe = subprocess.run(["/usr/bin/otool", *args, str(path)], capture_output=True, text=True, check=False)
            if probe.returncode:
                errors.append(f"cannot read native TLS {error_label}: {name}")
                continue
            values = [line.strip().split(" (compatibility version", 1)[0] for line in probe.stdout.splitlines()[1:] if line.strip()]
            if args == ["-L"]:
                values = sorted(value for value in values if value != component.get("installName"))
            if values != expected:
                errors.append(f"native TLS {error_label} mismatch: {name}")
    return errors


def inspect_runtime(
    runtime: Path,
    stage: str = "baseline",
    enforce_entitlements: bool = True,
) -> dict[str, Any]:
    if stage == "baseline":
        stage = "host-baseline"
    root = runtime.expanduser().resolve()
    live_root = (Path.home() / "Library/Application Support/ProtonMac/Runtimes").resolve()
    result: dict[str, Any] = {
        "runtime": str(root),
        "stage": stage,
        "errors": [],
        "machO": [],
    }
    if stage not in {"host-baseline", "cpu", "graphics"}:
        raise HarnessError(f"unknown stage: {stage}")
    if _is_relative_to(root, live_root):
        result["errors"].append("refusing to gate a live ProtonMac runtime; use an isolated candidate")
    if not root.is_dir():
        result["errors"].append("runtime directory does not exist")
        result["ok"] = False
        return result
    manifest_path = root / "ProtonMacRuntime.json"
    try:
        manifest = load_json(manifest_path)
        result["manifestErrors"] = validate_runtime_manifest(manifest)
        result["errors"].extend(result["manifestErrors"])
        if manifest.get("artifactStage") != stage:
            result["errors"].append(
                f"manifest artifactStage {manifest.get('artifactStage')!r} does not match gate stage {stage!r}"
            )
    except HarnessError as error:
        manifest = {}
        result["errors"].append(str(error))
    provenance = manifest.get("provenance", {}) if isinstance(manifest, dict) else {}
    lock_name = provenance.get("lockFile") if isinstance(provenance, dict) else None
    if isinstance(lock_name, str):
        lock_path = root / lock_name
        if not lock_path.is_file():
            result["errors"].append(f"runtime provenance lock is missing: {lock_name}")
        else:
            actual = sha256_file(lock_path)
            result["provenanceLockSha256"] = actual
            if actual != provenance.get("lockSha256"):
                result["errors"].append("runtime provenance lock checksum mismatch")
            try:
                result["sourceLockErrors"] = validate_source_lock(load_json(lock_path))
                result["errors"].extend(result["sourceLockErrors"])
            except HarnessError as error:
                result["errors"].append(str(error))
    embedded_pairs: list[tuple[str, str]] = []
    if manifest.get("launchable") is True:
        embedded_pairs.extend(
            [
                ("forkEvidenceFile", "forkEvidenceSha256"),
                ("forkLockFile", "forkLockSha256"),
            ]
        )
    if manifest.get("artifactStage") == "graphics":
        embedded_pairs.extend(DXMT_PROVENANCE_PAIRS)
    if manifest.get('nativeExecution') is not None:
        embedded_pairs.append(('nativeDependencySigningEvidenceFile',
                               'nativeDependencySigningEvidenceSha256'))
    if any(
        key in provenance for key in WINE_INCREMENTAL_PROVENANCE_PAIR
    ):
        embedded_pairs.append(WINE_INCREMENTAL_PROVENANCE_PAIR)
    if any(
        key in provenance
        for pair in NATIVE_DEPENDENCY_PROVENANCE_PAIRS
        for key in pair
    ):
        embedded_pairs.extend(NATIVE_DEPENDENCY_PROVENANCE_PAIRS)
    if any(
        key in provenance
        for pair in NATIVE_TLS_PROVENANCE_PAIRS
        for key in pair
    ):
        embedded_pairs.extend(NATIVE_TLS_PROVENANCE_PAIRS)
    result["embeddedProvenance"] = []
    for path_key, hash_key in embedded_pairs:
        name = provenance.get(path_key) if isinstance(provenance, dict) else None
        if not isinstance(name, str):
            continue
        path = root / name
        entry = {"kind": path_key, "path": name}
        if path.is_symlink() or not path.is_file() or not _is_relative_to(path.resolve(), root):
            result["errors"].append(f"runtime provenance file is missing or unsafe: {name}")
        else:
            actual = sha256_file(path)
            entry["sha256"] = actual
            if actual != provenance.get(hash_key):
                result["errors"].append(f"runtime provenance checksum mismatch: {hash_key}")
        result["embeddedProvenance"].append(entry)
    if isinstance(manifest.get("nativeDependencyBundle"), dict):
        result["nativeDependencyBundleErrors"] = validate_native_dependency_bundle(
            root,
            manifest,
        )
        result["errors"].extend(result["nativeDependencyBundleErrors"])
    if isinstance(manifest.get("nativeTLSBundle"), dict):
        result["nativeTLSBundleErrors"] = validate_native_tls_bundle(root, manifest)
        result["errors"].extend(result["nativeTLSBundleErrors"])
    if manifest.get("artifactStage") == "graphics":
        result["dxmtSigningTransformationErrors"] = (
            validate_dxmt_signing_transformation(root, manifest)
        )
        result["errors"].extend(result["dxmtSigningTransformationErrors"])
    symlink_escapes: list[str] = []
    debris: list[str] = []
    regular_files: list[Path] = []
    for path in sorted(root.rglob("*"), key=lambda value: value.as_posix()):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            if not _is_relative_to(path.resolve(), root):
                symlink_escapes.append(relative)
            continue
        if path.is_file():
            regular_files.append(path)
            if any(token in path.name for token in (".bak", ".protonmac-", ".before-")):
                debris.append(relative)
    result["symlinkEscapes"] = symlink_escapes
    result["hotpatchDebris"] = debris
    if symlink_escapes:
        result["errors"].append("runtime contains symlinks escaping the immutable candidate")
    if debris:
        result["errors"].append("runtime contains hot-patch debris")
    try:
        restricted_xattrs = find_disallowed_runtime_xattrs(root)
    except HarnessError as error:
        restricted_xattrs = {}
        result["errors"].append(str(error))
    result["disallowedExtendedAttributes"] = restricted_xattrs
    if restricted_xattrs:
        result["errors"].append(
            "runtime regular files retain prohibited Gatekeeper metadata: "
            + summarize_xattr_findings(restricted_xattrs)
        )
    result["checksumErrors"] = verify_checksum_manifest(root)
    result["errors"].extend(result["checksumErrors"])
    native_role = None
    native_entry = None
    try:
        from native4k_bundle import validate_native4k_bundle
        native_role = validate_native4k_bundle(root, manifest)
        if native_role is not None:
            native_entry = parse_native4k_declaration(manifest).entry_point
            result['nativeExecutionRole'] = native_role
    except (HarnessError, OSError, ValueError, subprocess.SubprocessError) as error:
        result['errors'].append('Native4K role validation failed: ' + str(error))
    team_ids: set[str] = set()
    missing_team_id: list[str] = []
    for path in regular_files:
        if not _has_macho_magic(path):
            continue
        description = describe_file(path)
        entry = {"path": path.relative_to(root).as_posix(), "description": description}
        result["machO"].append(entry)
        if "Mach-O" not in description or not re.search(r"\barm64e?\b", description):
            result["errors"].append(f"host Mach-O lacks an ARM64 slice: {entry['path']}")
        signature_error = codesign_verify(path)
        if signature_error:
            result["errors"].append(
                f"invalid code signature for {entry['path']}: {signature_error}"
            )
        team_id = codesign_team_identifier(path)
        if team_id:
            team_ids.add(team_id)
        else:
            missing_team_id.append(entry["path"])
        try:
            arm64_slices = arm64_macho_slices(path)
        except HarnessError as error:
            result["errors"].append(str(error))
            arm64_slices = []
        if not arm64_slices and re.search(r"\barm64e?\b", description):
            result["errors"].append(
                f"host Mach-O has no validated ARM64 slice: {entry['path']}"
            )
        executable_pagezero_sizes: list[int] = []
        slice_entries: list[dict[str, Any]] = []
        for slice_info in arm64_slices:
            slice_entry: dict[str, Any] = {
                "offset": slice_info.offset,
                "size": slice_info.size,
                "cpuSubtype": f"0x{slice_info.cpu_subtype & 0xffffffff:08x}",
                "fileType": slice_info.file_type,
                "minimumMacOS": (
                    format_macos_version(slice_info.minimum_macos)
                    if slice_info.minimum_macos is not None
                    else None
                ),
                "sdkMacOS": (
                    format_macos_version(slice_info.sdk_macos)
                    if slice_info.sdk_macos is not None
                    else None
                ),
            }
            if slice_info.minimum_macos is None:
                result["errors"].append(
                    f"ARM64 slice has no macOS minimum-version load command: {entry['path']} "
                    f"at 0x{slice_info.offset:x}"
                )
            elif slice_info.minimum_macos > ARM64EC_MINIMUM_MACOS and entry['path'] != native_entry:
                result["errors"].append(
                    f"ARM64 slice requires macOS {format_macos_version(slice_info.minimum_macos)}, "
                    f"above supported {format_macos_version(ARM64EC_MINIMUM_MACOS)}: "
                    f"{entry['path']} at 0x{slice_info.offset:x}"
                )
            if slice_info.file_type == MH_EXECUTE:
                pagezero_size = slice_info.pagezero_size
                slice_entry["pageZeroSize"] = pagezero_size
                if pagezero_size is not None:
                    executable_pagezero_sizes.append(pagezero_size)
                    if pagezero_size < ARM64_HARD_PAGEZERO_SIZE and entry['path'] != native_entry:
                        result["errors"].append(
                            "XNU rejects ARM64 executable slice with __PAGEZERO below 4 GiB: "
                            f"{entry['path']} at 0x{slice_info.offset:x}"
                        )
            slice_entries.append(slice_entry)
        if slice_entries:
            entry["arm64Slices"] = slice_entries
        if executable_pagezero_sizes:
            entry["pageZeroSize"] = min(executable_pagezero_sizes)
    if not result["machO"]:
        result["errors"].append("runtime contains no Mach-O host binaries")
    for relative in ("bin/wine", "bin/wineboot", "bin/wineserver"):
        path = root / relative
        if not path.exists():
            result["errors"].append(f"required host executable is missing: {relative}")
        elif not _has_macho_magic(path.resolve()):
            result["errors"].append(f"required host executable is not Mach-O: {relative}")
    result["x18ABIHostErrors"] = validate_arm64_x18_abi_host_executables(root)
    result["errors"].extend(result["x18ABIHostErrors"])
    ntdll = root / "lib/wine/aarch64-windows/ntdll.dll"
    if not ntdll.is_file() or ntdll.is_symlink():
        result["errors"].append(
            "ARM64X Wine system DLL is missing at lib/wine/aarch64-windows/ntdll.dll"
        )
    else:
        raw_machine = pe_machine(ntdll)
        machine = effective_pe_machine(ntdll)
        sections = pe_section_names(ntdll)
        result["arm64xNtdll"] = {
            "path": ntdll.relative_to(root).as_posix(),
            "rawPEMachine": f"0x{raw_machine:04x}" if raw_machine is not None else None,
            "peMachine": f"0x{machine:04x}" if machine is not None else None,
            "hasA64XRM": ".a64xrm" in sections,
        }
        if machine != PE_MACHINE_ARM64X or ".a64xrm" not in sections:
            result["errors"].append("Wine ntdll.dll is not an ARM64X image with .a64xrm metadata")
    signing = manifest.get("signing", {}) if isinstance(manifest, dict) else {}
    signing_identity = signing.get("identity") if isinstance(signing, dict) else None
    if signing_identity != "-":
        if missing_team_id or len(team_ids) != 1:
            result["errors"].append(
                "Developer ID candidate Mach-O files must share one non-empty Team Identifier"
            )
        else:
            result["signingTeamIdentifier"] = next(iter(team_ids))
    if enforce_entitlements:
        wine = root / "bin/wine"
        if wine.exists() and _has_macho_magic(wine.resolve()):
            entitlements, error = read_entitlements(wine.resolve())
            result["wineEntitlements"] = entitlements
            if error:
                result["errors"].append(f"cannot verify bin/wine JIT entitlements: {error}")
            else:
                for entitlement in manifest.get("jitEntitlements", []):
                    if entitlements.get(entitlement) is not True:
                        result["errors"].append(f"bin/wine lacks required entitlement {entitlement}")
                allowed = set(manifest.get("jitEntitlements", []))
                unexpected = sorted(set(entitlements) - allowed)
                if unexpected:
                    result["errors"].append(
                        f"bin/wine carries non-allowlisted entitlements: {', '.join(unexpected)}"
                    )
    if stage in {"cpu", "graphics"}:
        fex_pe = root / "lib/wine/aarch64-windows/libarm64ecfex.dll"
        fex_unix = root / "lib/wine/aarch64-unix/libarm64ecfex.so"
        shadow_fex_unix = (
            root / "lib/wine/aarch64-unix" / SHADOW_FEX_UNIX_HELPER_NAME
        )
        if not fex_pe.is_file() or fex_pe.is_symlink():
            result["errors"].append(
                "CPU stage is missing regular lib/wine/aarch64-windows/libarm64ecfex.dll"
            )
        elif effective_pe_machine(fex_pe) != PE_MACHINE_ARM64EC:
            result["errors"].append("libarm64ecfex.dll is not an ARM64EC PE image")
        if not fex_unix.is_file() or fex_unix.is_symlink():
            result["errors"].append(
                "CPU stage is missing regular lib/wine/aarch64-unix/libarm64ecfex.so"
            )
        else:
            description = describe_file(fex_unix)
            if "Mach-O" not in description or not re.search(r"\barm64e?\b", description):
                result["errors"].append("libarm64ecfex.so is not an ARM64 Mach-O library")
        if not shadow_fex_unix.is_file() or shadow_fex_unix.is_symlink():
            result["errors"].append(
                "CPU stage is missing regular lib/wine/aarch64-unix/"
                + SHADOW_FEX_UNIX_HELPER_NAME
            )
        else:
            description = describe_file(shadow_fex_unix)
            result["shadowFEXUnixHelper"] = {
                "path": shadow_fex_unix.relative_to(root).as_posix(),
                "sha256": sha256_file(shadow_fex_unix),
                "description": description,
            }
            if "Mach-O" not in description or not re.search(r"\barm64e?\b", description):
                result["errors"].append(
                    SHADOW_FEX_UNIX_HELPER_NAME + " is not an ARM64 Mach-O library"
                )
        registry_template = root / "share/protonmac/arm64ec-fex/FEXEmulators.reg"
        if not registry_template.is_file() or registry_template.is_symlink():
            result["errors"].append(
                "CPU stage is missing the regular FEXEmulators.reg bottle template"
            )
        else:
            try:
                registry_contents = registry_template.read_text(encoding="utf-8")
            except (OSError, UnicodeError) as error:
                result["errors"].append(f"cannot read FEXEmulators.reg: {error}")
            else:
                if registry_contents != EXPECTED_FEX_EMULATOR_REGISTRY:
                    result["errors"].append(
                        "FEXEmulators.reg does not select the pinned FEX emulator DLLs"
                    )
    if manifest.get("windowsSteamSupport") == "experimental-fex":
        result["fexWineInfDefaultErrors"] = fex_wine_inf_default_errors(
            root / FEX_WINE_INF_RELATIVE_PATH
        )
        result["errors"].extend(result["fexWineInfDefaultErrors"])
        wow64_pe = root / "lib/wine/aarch64-windows/libwow64fex.dll"
        wow64_unix = root / "lib/wine/aarch64-unix/libwow64fex.so"
        wow64_shadow_unix = (
            root
            / "lib/wine/aarch64-unix"
            / WOW64_SHADOW_FEX_UNIX_HELPER_NAME
        )
        i386_ntdll = root / "lib/wine/i386-windows/ntdll.dll"
        if not wow64_pe.is_file() or wow64_pe.is_symlink():
            result["errors"].append(
                "Windows Steam support is missing regular "
                "lib/wine/aarch64-windows/libwow64fex.dll"
            )
        elif pe_machine(wow64_pe) != PE_MACHINE_ARM64:
            result["errors"].append("libwow64fex.dll is not an ARM64 PE image")
        else:
            result["wow64CpuPELayout"] = pe_image_layout(wow64_pe)
            result["errors"].extend(wow64_cpu_pe_layout_errors(wow64_pe))
        if not wow64_unix.is_file() or wow64_unix.is_symlink():
            result["errors"].append(
                "Windows Steam support is missing regular "
                "lib/wine/aarch64-unix/libwow64fex.so"
            )
        else:
            description = describe_file(wow64_unix)
            if "Mach-O" not in description or not re.search(r"\barm64e?\b", description):
                result["errors"].append("libwow64fex.so is not an ARM64 Mach-O library")
        if not wow64_shadow_unix.is_file() or wow64_shadow_unix.is_symlink():
            result["errors"].append(
                "Windows Steam support is missing regular "
                "lib/wine/aarch64-unix/"
                + WOW64_SHADOW_FEX_UNIX_HELPER_NAME
            )
        else:
            description = describe_file(wow64_shadow_unix)
            result["wow64ShadowFEXUnixHelper"] = {
                "path": wow64_shadow_unix.relative_to(root).as_posix(),
                "sha256": sha256_file(wow64_shadow_unix),
                "description": description,
            }
            if "Mach-O" not in description or not re.search(r"\barm64e?\b", description):
                result["errors"].append(
                    WOW64_SHADOW_FEX_UNIX_HELPER_NAME
                    + " is not an ARM64 Mach-O library"
                )
        if not i386_ntdll.is_file() or i386_ntdll.is_symlink():
            result["errors"].append(
                "Windows Steam support is missing regular lib/wine/i386-windows/ntdll.dll"
            )
        elif pe_machine(i386_ntdll) != PE_MACHINE_I386:
            result["errors"].append("i386-windows/ntdll.dll is not an x86 PE image")
        for name in ("wow64.dll", "wow64win.dll"):
            core_dll = root / "lib/wine/aarch64-windows" / name
            if not core_dll.is_file() or core_dll.is_symlink():
                result["errors"].append(
                    f"Windows Steam support is missing regular "
                    f"lib/wine/aarch64-windows/{name}"
                )
            elif pe_machine(core_dll) != PE_MACHINE_ARM64:
                result["errors"].append(f"aarch64-windows/{name} is not an ARM64 PE image")
    if stage == "graphics":
        renderer_manifest = root / "lib/protonmac/renderers/dxmt/RendererBundle.json"
        result["dxmtBundle"] = validate_dxmt_bundle(renderer_manifest)
        result["errors"].extend(result["dxmtBundle"]["errors"])
    result["ok"] = not result["errors"]
    return result


class _ProcArchInfo(ctypes.Structure):
    _fields_ = [("cpu_type", ctypes.c_int32), ("cpu_subtype", ctypes.c_int32)]


def process_architecture(pid: int) -> str:
    libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    libproc.proc_pidinfo.argtypes = [
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_uint64,
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    libproc.proc_pidinfo.restype = ctypes.c_int
    info = _ProcArchInfo()
    size = ctypes.sizeof(info)
    written = libproc.proc_pidinfo(pid, PROC_PIDARCHINFO, 0, ctypes.byref(info), size)
    if written != size:
        return "unavailable"
    if info.cpu_type == CPU_TYPE_ARM64:
        return "arm64"
    if info.cpu_type == CPU_TYPE_X86_64:
        return "x86_64"
    return f"cpu-type-0x{info.cpu_type & 0xFFFFFFFF:08x}"


def _process_table() -> dict[int, tuple[int, int, str, str]]:
    result = subprocess.run(
        ["/bin/ps", "-axo", "pid=,ppid=,pgid=,state=,command="],
        capture_output=True,
        text=True,
        check=False,
    )
    table: dict[int, tuple[int, int, str, str]] = {}
    for line in result.stdout.splitlines():
        parts = line.strip().split(None, 4)
        if len(parts) < 4:
            continue
        try:
            pid, ppid, pgid = int(parts[0]), int(parts[1]), int(parts[2])
        except ValueError:
            continue
        table[pid] = (ppid, pgid, parts[3], parts[4] if len(parts) == 5 else "")
    return table


def _stable_process_architecture(pid: int) -> str | None:
    """Distinguish a live unclassifiable process from an exit-time libproc race.

    PROC_PIDARCHINFO can disappear just before `ps` changes the same process to
    zombie state. A live process that remains unclassifiable still fails the
    Rosetta gate; a process that has exited is no longer executing code and is
    omitted unless it already supplied a live architecture sample.
    """
    architecture = process_architecture(pid)
    if architecture != "unavailable":
        return architecture
    for _ in range(2):
        process = _process_table().get(pid)
        if process is None or process[2].startswith("Z"):
            return None
        time.sleep(0.002)
        architecture = process_architecture(pid)
        if architecture != "unavailable":
            return architecture
    process = _process_table().get(pid)
    if process is None or process[2].startswith("Z"):
        return None
    return "unavailable"


def _descendants(root_pid: int, table: dict[int, tuple[int, int, str, str]]) -> set[int]:
    found = {root_pid}
    changed = True
    while changed:
        changed = False
        for pid, (ppid, _, _, _) in table.items():
            if ppid in found and pid not in found:
                found.add(pid)
                changed = True
    return found


def _command_has_marker(command: str, markers: tuple[str, ...]) -> bool:
    folded = command.casefold()
    return any(marker in folded for marker in markers)


def _process_working_directory(pid: int) -> Path | None:
    """Return only a process cwd, without inspecting its environment or files."""
    try:
        result = subprocess.run(
            ["/usr/sbin/lsof", "-a", "-p", str(pid), "-d", "cwd", "-Fn"],
            capture_output=True,
            text=True,
            check=False,
            timeout=1.0,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    for line in result.stdout.splitlines():
        if line.startswith("n") and len(line) > 1:
            try:
                return Path(line[1:]).resolve()
            except OSError:
                return None
    return None


def monitor_command(
    command: list[str],
    timeout: float,
    poll_interval: float = 0.02,
    environment: dict[str, str] | None = None,
    working_directory: Path | None = None,
    observe_process_group_until_timeout: bool = False,
    associated_process_markers: Iterable[str] | None = None,
    associated_working_directory: Path | None = None,
    terminate_associated_processes: bool = False,
) -> dict[str, Any]:
    if not command:
        raise HarnessError("launch command is empty")
    if Path(command[0]).name == "arch" and any(arg in {"-x86_64", "-i386"} for arg in command[1:]):
        raise HarnessError("refusing a Rosetta launch prefix")
    resolved_working_directory: Path | None = None
    if working_directory is not None:
        candidate = working_directory.expanduser()
        if candidate.is_symlink() or not candidate.is_dir():
            raise HarnessError("launch working directory must be a real directory")
        resolved_working_directory = candidate.resolve()
    markers = tuple(
        marker.casefold()
        for marker in (associated_process_markers or ())
        if isinstance(marker, str) and marker
    )
    if bool(markers) != (associated_working_directory is not None):
        raise HarnessError(
            "associated process markers require an associated working directory"
        )
    if terminate_associated_processes and not markers:
        raise HarnessError(
            "associated process termination requires process markers"
        )
    resolved_associated_working_directory: Path | None = None
    if associated_working_directory is not None:
        candidate = associated_working_directory.expanduser()
        if candidate.is_symlink() or not candidate.is_dir():
            raise HarnessError("associated working directory must be a real directory")
        resolved_associated_working_directory = candidate.resolve()
    # This snapshot intentionally happens before Popen.  A matching process
    # which existed before this launch is never eligible for adoption.
    preexisting_associated_candidates = {
        pid
        for pid, (_, _, _, process_command) in _process_table().items()
        if markers and _command_has_marker(process_command, markers)
    }
    started = time.monotonic()
    process = subprocess.Popen(
        command,
        start_new_session=True,
        env=environment,
        cwd=resolved_working_directory,
    )
    observed: dict[int, dict[str, Any]] = {}
    violations: dict[tuple[int, str, str], dict[str, Any]] = {}
    timed_out = False
    live_processes_at_timeout: list[int] = []
    root_exit_observed_at: float | None = None
    associated: set[int] = set()
    pending_associated: dict[int, str] = {}
    association_errors: dict[int, dict[str, Any]] = {}
    cwd_cache: dict[int, Path | None] = {}
    terminated_associated: list[int] = []
    associated_cleanup_failures: list[int] = []

    def owned_associated_process(pid: int) -> bool:
        """Re-authenticate an associated PID immediately before signalling it."""
        if pid == process.pid or pid in preexisting_associated_candidates:
            return False
        entry = _process_table().get(pid)
        if entry is None:
            return False
        _, _, state, process_command = entry
        if state.startswith("Z") or not _command_has_marker(process_command, markers):
            return False
        return _process_working_directory(pid) == resolved_associated_working_directory

    def record_sample(
        pid: int,
        ppid: int,
        process_command: str,
        architecture: str | None,
    ) -> None:
        """Record one live architecture observation and enforce Rosetta policy."""
        if architecture is None:
            return
        # libproc no longer exposes architecture for a zombie. It is not
        # executing code at that point, and an earlier live sample remains the
        # relevant evidence. A process seen only as a zombie is left
        # unobserved, which keeps the overall gate fail-closed.
        if architecture == "unavailable" and "<defunct>" in process_command:
            return
        if architecture == "unavailable" and pid in observed:
            # A live ARM64 sample already exists for this PID. libproc can
            # briefly stop returning PROC_PIDARCHINFO while the process exits;
            # an actual Rosetta exec reports x86_64 and is still recorded.
            return
        entry = observed.setdefault(
            pid,
            {
                "pid": pid,
                "ppid": ppid,
                "architecture": architecture,
                "command": process_command,
                "samples": [],
            },
        )
        entry["ppid"] = ppid
        entry["architecture"] = architecture
        entry["command"] = process_command
        state = {"architecture": architecture, "command": process_command}
        if not entry["samples"] or entry["samples"][-1] != state:
            entry["samples"].append(state)
        if (
            architecture != "arm64"
            or "/usr/libexec/oah" in process_command
            or ("/usr/bin/arch" in process_command and "-x86_64" in process_command)
        ):
            violations[(pid, architecture, process_command)] = {
                "pid": pid,
                "ppid": ppid,
                **state,
            }

    def sample(pid: int, ppid: int, process_command: str) -> None:
        """Resample a PID so fork-to-exec architecture changes cannot hide."""
        record_sample(
            pid,
            ppid,
            process_command,
            _stable_process_architecture(pid),
        )

    # Popen returns only after the child has execed. Sample that owned PID
    # before the first full process-table walk: a successful PE32 probe can
    # otherwise exit before /bin/ps is scheduled. This is still libproc
    # evidence of the executing host process, not an inference from a marker
    # or an empty Rosetta-violation list.
    launch_command = " ".join(command)
    record_sample(process.pid, os.getpid(), launch_command, process_architecture(process.pid))
    if (
        markers
        and resolved_working_directory == resolved_associated_working_directory
        and _command_has_marker(launch_command, markers)
    ):
        # The root is the PID we just created with the already-validated cwd;
        # it is an owned association without a later ps/lsof adoption race.
        associated.add(process.pid)

    try:
        while True:
            table = _process_table()
            if markers:
                for pid, (_, _, state, process_command) in table.items():
                    if (
                        pid in preexisting_associated_candidates
                        or pid in associated
                        or state.startswith("Z")
                        or not _command_has_marker(process_command, markers)
                    ):
                        continue
                    # Do not cache a missing cwd: a process can briefly be
                    # unobservable while it is execing, so retry on later polls.
                    cwd = cwd_cache.get(pid)
                    if cwd is None:
                        cwd = _process_working_directory(pid)
                        if cwd is not None:
                            cwd_cache[pid] = cwd
                    if cwd == resolved_associated_working_directory:
                        associated.add(pid)
                        pending_associated.pop(pid, None)
                        association_errors.pop(pid, None)
                    elif cwd is None:
                        pending_associated[pid] = "working-directory-unavailable"
                    else:
                        pending_associated.pop(pid, None)
                        association_errors[pid] = {
                            "pid": pid,
                            "reason": "working-directory-mismatch",
                        }
            # Keep every process already seen as a tracking root. Wine servers
            # may daemonize and be re-parented before their own children exec;
            # dropping those PIDs would make the proof incomplete.
            tracking_roots = {process.pid}
            tracking_roots.update(pid for pid in observed if pid in table)
            current: set[int] = {
                pid for pid, (_, pgid, _, _) in table.items() if pgid == process.pid
            }
            for root_pid in tracking_roots:
                current.update(_descendants(root_pid, table))
            current.update(associated)
            for pid in sorted(current):
                if pid in table:
                    ppid, _, state, process_command = table[pid]
                    if not state.startswith("Z"):
                        sample(pid, ppid, process_command)
            exit_code = process.poll()
            if exit_code is not None:
                if root_exit_observed_at is None:
                    root_exit_observed_at = time.monotonic()
                live_group = {
                    pid
                    for pid in current
                    if pid != process.pid and pid in table and not table[pid][2].startswith("Z")
                }
                if observe_process_group_until_timeout and live_group:
                    if time.monotonic() - started >= timeout:
                        timed_out = True
                        live_processes_at_timeout = sorted(live_group)
                        break
                    time.sleep(poll_interval)
                    continue
                if (
                    observe_process_group_until_timeout
                    and markers
                    and not live_group
                    and time.monotonic() - root_exit_observed_at < 0.25
                ):
                    # A Wine child can daemonize into a new process group just
                    # after the launcher exits. Keep the association window
                    # open long enough to observe its exec and authenticated
                    # cwd instead of mistaking the parent exit for completion.
                    time.sleep(poll_interval)
                    continue
                # Give daemonizing Wine children a short window to exec so
                # their final architecture is sampled. Persistent wineserver
                # processes are terminated with the owned process group in
                # the finally block below.
                if not live_group or time.monotonic() - root_exit_observed_at >= 0.25:
                    break
            if time.monotonic() - started >= timeout:
                timed_out = True
                live_processes_at_timeout = sorted(
                    pid
                    for pid in current
                    if pid in table and not table[pid][2].startswith("Z")
                )
                break
            time.sleep(poll_interval)
    finally:
        # The monitor owns this new process group. Clean up wineserver or any
        # other descendants even when the root command has already exited.
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        if process.poll() is None:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
        if terminate_associated_processes:
            candidates = {
                pid for pid in associated if owned_associated_process(pid)
            }
            for pid in sorted(candidates):
                try:
                    os.kill(pid, signal.SIGTERM)
                    terminated_associated.append(pid)
                except ProcessLookupError:
                    pass
            deadline = time.monotonic() + 5.0
            while candidates and time.monotonic() < deadline:
                candidates = {
                    pid for pid in candidates if owned_associated_process(pid)
                }
                if candidates:
                    time.sleep(0.02)
            for pid in sorted(candidates):
                if not owned_associated_process(pid):
                    continue
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    continue
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and owned_associated_process(pid):
                    time.sleep(0.02)
                if owned_associated_process(pid):
                    associated_cleanup_failures.append(pid)
    exit_code = process.returncode
    for pid, reason in pending_associated.items():
        if pid not in associated:
            association_errors[pid] = {"pid": pid, "reason": reason}
    result = {
        "command": command,
        "durationSeconds": round(time.monotonic() - started, 3),
        "exitCode": exit_code,
        "timedOut": timed_out,
        "liveProcessesAtTimeout": live_processes_at_timeout,
        "observedProcesses": list(observed.values()),
        "rosettaViolations": list(violations.values()),
        "associatedProcesses": sorted(associated),
        "terminatedAssociatedProcesses": sorted(set(terminated_associated)),
        "associatedCleanupFailures": associated_cleanup_failures,
        "ok": (
            not timed_out
            and exit_code == 0
            and bool(observed)
            and not violations
            and not association_errors
            and not associated_cleanup_failures
        ),
    }
    if markers:
        result["associationErrors"] = list(association_errors.values())
    return result


def parse_source_arguments(values: Iterable[str]) -> dict[str, Path]:
    parsed: dict[str, Path] = {}
    for value in values:
        if "=" not in value:
            raise HarnessError(f"source must use NAME=PATH syntax: {value!r}")
        name, raw_path = value.split("=", 1)
        if not name or not raw_path or name in parsed:
            raise HarnessError(f"invalid or duplicate source argument: {value!r}")
        parsed[name] = Path(raw_path)
    return parsed


def write_report(report: dict[str, Any], output: Path | None) -> None:
    payload = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if output is None:
        print(payload, end="")
        return
    destination = output.expanduser().resolve()
    if destination.exists():
        raise HarnessError(f"refusing to overwrite evidence report: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.{os.getpid()}.tmp")
    try:
        temporary.write_text(payload, encoding="utf-8")
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
