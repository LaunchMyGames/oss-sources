#!/usr/bin/env python3
"""Offline, hash-locked GStreamer + FFmpeg closure for Wine's media backends.

Wine's ``winegstreamer.so`` (Media Foundation, DirectShow, WMReader) and
``winedmo.so`` (the FFmpeg demuxer used by ``mfsrcsnk``) must not depend on a
Homebrew GStreamer or FFmpeg.  This tool builds the exact closure they need
from checksum-locked release tarballs and publishes it in the same shape as the
other native dependency bundles:

* ``prefix/``   linker-facing headers, ``@rpath`` dylibs and pkg-config files
                for Wine's configure;
* ``runtime/``  the runtime copies: libraries (``@loader_path``) for
                ``lib/wine/aarch64-unix`` and plugins for ``lib/gstreamer-1.0``;
* ``licenses/`` the locked licence texts of every component;
* the embedded lock and ``GStreamerBundleEvidence.json``.

Like ``materialize_wine_tls_dependencies.py`` it has no downloader: archives are
inputs, untrusted until their lock digests match.  FFmpeg is configured without
``--enable-gpl``/``--enable-version3``/``--enable-nonfree`` and the validation
smoke test asserts ``avcodec_license()`` is LGPL 2.1+.

Codec policy (patents, not copyright): H.264/HEVC decode through
gst-plugins-bad ``applemedia`` (``vtdec``/``vtdec_hw``, VideoToolbox) and AAC /
E-AC-3 through FFmpeg's AudioToolbox wrappers (``aac_at``/``eac3_at``), i.e.
Apple's licensed decoders.  FFmpeg's own patent-encumbered decoders (H.264,
HEVC, AAC, E-AC-3, VC-1/WMV3, WMV1/2, MS-MPEG-4, MPEG-4 part 2, WMA*) are only
built in the ``ffmpeg-patented`` variant (``--ffmpeg-patented``, surfaced by
``build.sh --gstreamer-ffmpeg-patented``), which is off by default.  The
default variant's smoke test proves those decoders are absent.
"""
from __future__ import annotations

import argparse
import ctypes  # noqa: F401  (kept for parity with the sibling materializers)
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from _harness import HarnessError, arm64_macho_slices, sha256_file  # noqa: E402
from macho_reproducibility import (  # noqa: E402
    _ad_hoc_sign,
    _format_uuid,
    _macho_uuid_layout,
    _normalize_reproducible_uuid,
)
from materialize_wine_tls_dependencies import (  # noqa: E402
    _canonical,
    _child_environment,
    _immutable,
    _manifest,
    _regular,
    _safe_root,
    _validate_immutable,
    _within,
)

ROOT = SCRIPT_DIR.parents[1]
DEFAULT_LOCK = ROOT / "Config/arm64ec-fex/ProtonMacGStreamerBundle.lock.json"
EMBEDDED_LOCK = DEFAULT_LOCK.name
EVIDENCE = "GStreamerBundleEvidence.json"
COMPONENTS = (
    "proxy-libintl",
    "pcre2",
    "glib",
    "ffmpeg",
    "gstreamer",
    "gst-plugins-base",
    "gst-plugins-good",
    "gst-plugins-bad",
    "gst-plugins-ugly",
    "gst-libav",
)
LOGICAL_PREFIX = Path("/protonmac/gstreamer")
LIBRARY_RELATIVE = Path("lib/wine/aarch64-unix")
PLUGIN_RELATIVE = Path("lib/gstreamer-1.0")
PROVENANCE_RELATIVE = Path("share/protonmac/gstreamer-bundle")
LICENSE_RELATIVE = Path("share/licenses/protonmac-gstreamer")
PLUGIN_TO_LIBRARY = "@loader_path/../wine/aarch64-unix"
LIVE_ROOT = Path.home() / "Library/Application Support/ProtonMac/Runtimes"
EXPECTED_SDK_VERSION = "26.5"
FFMPEG_LICENSE = "LGPL version 2.1 or later"
SYSTEM_PREFIXES = ("/usr/lib/", "/System/Library/")
# Strings that must never reach a published binary besides the lexical and
# physical build roots (checked separately).  Load commands are audited
# exactly; this byte scan only catches baked-in Homebrew paths.  Generic
# spellings are not listed on purpose: glib's XDG default contains
# "/usr/local/share/" and FFmpeg's av_tempfile() formats "/tmp/%sXXXXXX".
BUILD_PATH_TOKENS = (b"/opt/homebrew",)
# Wine unix libraries that link the bundle.  A retrofit rewrites their
# Homebrew edges; a fresh Wine build links the published prefix directly.
WINE_CONSUMERS = ("winegstreamer.so", "winedmo.so")
DEFAULT_VARIANT = "default"
PATENTED_VARIANT = "ffmpeg-patented"
VARIANTS = (DEFAULT_VARIANT, PATENTED_VARIANT)
# FFmpeg decoders that implement patent-pooled formats.  The default build must
# contain none of them; only the opt-in variant may add (a subset of) them.
PATENT_ENCUMBERED_DECODERS = frozenset({
    "h264", "hevc", "mpeg4", "msmpeg4v1", "msmpeg4v2", "msmpeg4v3", "wmv1", "wmv2",
    "wmv3", "vc1", "aac", "aac_fixed", "aac_latm", "eac3", "wmav1", "wmav2", "wmapro",
    "wmavoice", "wmalossless", "h263", "h263p", "vvc", "dca", "truehd", "mlp",
})
# Notice shipped in the licence tree of the ffmpeg-patented variant only.
PATENT_NOTICE = "PATENT-NOTICE.txt"
DECODER_DESCRIPTIONS = {
    "h264": "H.264 / MPEG-4 AVC video",
    "hevc": "HEVC / H.265 video",
    "mpeg4": "MPEG-4 Part 2 video (incl. DivX/Xvid)",
    "msmpeg4v1": "Microsoft MPEG-4 v1 video",
    "msmpeg4v2": "Microsoft MPEG-4 v2 video",
    "msmpeg4v3": "Microsoft MPEG-4 v3 video (DivX 3)",
    "wmv1": "Windows Media Video 7 (WMV1)",
    "wmv2": "Windows Media Video 8 (WMV2)",
    "wmv3": "Windows Media Video 9 (WMV3)",
    "vc1": "SMPTE VC-1 video",
    "aac": "AAC audio",
    "aac_latm": "AAC-LATM audio",
    "eac3": "Dolby Digital Plus / E-AC-3 audio",
    "wmav1": "Windows Media Audio v1",
    "wmav2": "Windows Media Audio v2 (incl. xWMA)",
    "wmapro": "Windows Media Audio Professional",
    "wmavoice": "Windows Media Audio Voice",
}


def patent_notice(lock: dict[str, Any]) -> str:
    """The notice text, generated only from locked inputs (reproducible)."""
    variant = lock["variants"][PATENTED_VARIANT]
    ffmpeg = lock["sources"]["ffmpeg"]
    rows = "\n".join(f"  - {name:<10} {DECODER_DESCRIPTIONS.get(name, name)}"
                      for name in variant["extraDecoders"])
    return f"""ProtonMac GStreamer/FFmpeg bundle -- patent notice
=================================================

This runtime was built with the opt-in FFmpeg variant
({variant["buildFlag"]}). In addition to the default decoders, its
FFmpeg libraries (libavcodec) contain these decoders:

{rows}

The formats these decoders implement may be covered by patents in some
jurisdictions. Distributing or using decoders for them may require patent
licences, for example from MPEG LA, Via Licensing Alliance (Via LA), Access
Advance or Microsoft. This file is a notice only. It is not legal advice and
makes no statement about whether any licence is required or held in a
particular jurisdiction.

Where available, the runtime prefers Apple's platform decoders for H.264,
HEVC, AAC and E-AC-3: GStreamer "applemedia" (vtdec_hw/vtdec, VideoToolbox)
and FFmpeg's AudioToolbox wrappers (aac_at/eac3_at) are ranked above the
FFmpeg software decoders (GST_PLUGIN_FEATURE_RANK). The FFmpeg decoders above
are used for formats Apple does not decode, such as WMV, VC-1, MPEG-4 Part 2
and WMA (including xWMA), or when an Apple decoder is unavailable.

Source: the decoders are built from unmodified FFmpeg {ffmpeg["version"]} source, configured
LGPL-only (no --enable-gpl, --enable-version3 or --enable-nonfree; FFmpeg
reports "{FFMPEG_LICENSE}"):

  {ffmpeg["archiveFilename"]}
  sha256 {ffmpeg["sha256"]}
  {ffmpeg["url"]}

FFmpeg's licence texts are in ffmpeg/ next to this file.
"""


# Apple-licensed decoders the default variant must provide instead.
APPLE_DECODER_ELEMENTS = ("vtdec", "vtdec_hw", "avdec_aac_at", "avdec_eac3_at")

_RECORD_LOCK = False


# --------------------------------------------------------------------------- lock

def validate_lock(lock: dict[str, Any], *, allow_unrecorded: bool = False) -> list[str]:
    errors: list[str] = []
    identity = {
        "schemaVersion": 1,
        "kind": "protonmac-gstreamer-bundle-lock",
        "stage": "build-input",
        "deployable": False,
        "architecture": "arm64",
        "minimumMacOS": "14.0",
        "sdkVersion": EXPECTED_SDK_VERSION,
    }
    expected_keys = {*identity, "build", "sources", "runtime", "libraries", "plugins", "variants"}
    if not isinstance(lock, dict) or set(lock) != expected_keys or any(
        lock.get(k) != v for k, v in identity.items()
    ):
        return ["top-level contract is invalid"]
    build = lock["build"]
    if not isinstance(build, dict) or build.get("componentOrder") != list(COMPONENTS):
        errors.append("build component order is invalid")
    elif set(build.get("components", {})) != set(COMPONENTS):
        errors.append("build components must be exact")
    elif build.get("logicalInstallPrefix") != str(LOGICAL_PREFIX):
        errors.append("logical install prefix is invalid")
    elif not isinstance(build.get("buildRootLength"), int) or not 100 <= build["buildRootLength"] <= 240:
        errors.append("build root length must be a fixed integer (path-independent output)")
    else:
        env = build.get("environment", {})
        if "PKG_CONFIG_LIBDIR" not in env or "/opt/homebrew" in env.get("PKG_CONFIG_LIBDIR", ""):
            errors.append("PKG_CONFIG_LIBDIR must confine pkg-config to the build prefix")
        if env.get("PKG_CONFIG_PATH", "") != "":
            errors.append("PKG_CONFIG_PATH must be empty so no host .pc file is visible")
        ffmpeg = build["components"]["ffmpeg"].get("arguments", [])
        for forbidden in ("--enable-gpl", "--enable-version3", "--enable-nonfree"):
            if forbidden in ffmpeg:
                errors.append(f"FFmpeg must stay LGPL-2.1+: {forbidden} is locked out")
        if "--disable-autodetect" not in ffmpeg:
            errors.append("FFmpeg must not autodetect host libraries")
        encumbered = sorted(set(_ffmpeg_decoders(ffmpeg)) & PATENT_ENCUMBERED_DECODERS)
        if encumbered:
            errors.append(f"default FFmpeg must not build patent-encumbered decoders: {encumbered}")
    sources = lock["sources"]
    required_source = {"version", "url", "archiveFilename", "sha256", "sourceDirectory",
                       "license", "licenses", "upstreamChecksum"}
    if not isinstance(sources, dict) or set(sources) != set(COMPONENTS):
        errors.append("sources must be exact")
    else:
        for name, source in sources.items():
            if (
                not isinstance(source, dict)
                or set(source) != required_source
                or not re.fullmatch(r"[0-9a-f]{64}", source["sha256"])
                or not isinstance(source["licenses"], list)
                or not source["licenses"]
            ):
                errors.append(f"{name} source contract is invalid")
    runtime = lock["runtime"]
    if not isinstance(runtime, dict) or runtime.get("libraryRelativePath") != str(LIBRARY_RELATIVE) \
            or runtime.get("pluginRelativePath") != str(PLUGIN_RELATIVE) \
            or runtime.get("provenanceRelativePath") != str(PROVENANCE_RELATIVE) \
            or runtime.get("licenseRelativePath") != str(LICENSE_RELATIVE) \
            or not isinstance(runtime.get("requiredElements"), list) \
            or not isinstance(runtime.get("consumerLibraries"), list) \
            or not isinstance(runtime.get("environment"), dict):
        errors.append("runtime contract is invalid")
    for section in ("libraries", "plugins"):
        items = lock[section]
        if not isinstance(items, dict) or not items:
            errors.append(f"{section} must be a non-empty object")
            continue
        errors += _identity_errors(section, items, allow_unrecorded)
    variants = lock["variants"]
    if not isinstance(variants, dict) or set(variants) != {PATENTED_VARIANT}:
        errors.append(f"variants must be exactly {PATENTED_VARIANT!r}")
    else:
        variant = variants[PATENTED_VARIANT]
        if not isinstance(variant, dict) or set(variant) != {
            "buildFlag", "extraDecoders", "requiredElements", "libraries", "plugins",
            "patentNotice"
        } or variant["buildFlag"] != "--gstreamer-ffmpeg-patented" \
                or not isinstance(variant["patentNotice"], dict) \
                or variant["patentNotice"].get("path") != PATENT_NOTICE \
                or not re.fullmatch(r"[0-9a-f]{64}", str(variant["patentNotice"].get("sha256"))) \
                or not isinstance(variant["extraDecoders"], list) \
                or not set(variant["extraDecoders"]) <= PATENT_ENCUMBERED_DECODERS \
                or not isinstance(variant["requiredElements"], list):
            errors.append("ffmpeg-patented variant contract is invalid")
        else:
            for section in ("libraries", "plugins"):
                overrides = variant[section]
                if not isinstance(overrides, dict) or not set(overrides) <= set(lock[section]):
                    errors.append(f"ffmpeg-patented {section} overrides are invalid")
                else:
                    errors += _identity_errors(f"ffmpeg-patented {section}", overrides,
                                               allow_unrecorded)
            if not allow_unrecorded and not variant["libraries"]:
                errors.append("ffmpeg-patented variant has no recorded identity")
    return errors


def _identity_errors(section: str, items: dict[str, Any], allow_unrecorded: bool) -> list[str]:
    errors = []
    recorded = {"source", "runtimeSha256", "normalizedUUID", "dependencies"}
    for name, item in items.items():
        if not isinstance(item, dict) or not {"source"} <= set(item) <= recorded or \
                item.get("source") not in COMPONENTS:
            errors.append(f"{section} {name} contract is invalid")
        elif not allow_unrecorded and set(item) != recorded:
            errors.append(f"{section} {name} has no recorded identity")
    return errors


def _ffmpeg_decoders(arguments: list[str]) -> list[str]:
    return [name for argument in arguments if argument.startswith("--enable-decoder=")
            for name in argument.split("=", 1)[1].split(",") if name]


def effective_lock(lock: dict[str, Any], variant: str) -> dict[str, Any]:
    """The lock as one variant sees it: FFmpeg arguments, identities, elements."""
    if variant not in VARIANTS:
        raise HarnessError(f"unknown GStreamer bundle variant {variant!r}")
    result = json.loads(json.dumps(lock))
    result["variant"] = variant
    result["runtime"]["forbiddenElements"] = []
    overlay = lock["variants"][PATENTED_VARIANT]
    if variant == DEFAULT_VARIANT:
        result["runtime"]["forbiddenElements"] = list(overlay["requiredElements"])
        return result
    result["build"]["components"]["ffmpeg"]["arguments"].append(
        "--enable-decoder=" + ",".join(overlay["extraDecoders"]))
    result["runtime"]["requiredElements"] += overlay["requiredElements"]
    for section in ("libraries", "plugins"):
        for name, item in overlay[section].items():
            result[section][name] = dict(item)
    return result


def _load_lock(path: Path, *, allow_unrecorded: bool = False) -> dict[str, Any]:
    selected = _regular(path, "lock")
    if sha256_file(selected) != sha256_file(_regular(DEFAULT_LOCK, "repository lock")):
        raise HarnessError("selected lock differs from repository lock")
    try:
        lock = json.loads(selected.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise HarnessError(f"invalid lock: {exc}") from exc
    errors = validate_lock(lock, allow_unrecorded=allow_unrecorded)
    if errors:
        raise HarnessError("invalid lock: " + "; ".join(errors))
    return lock


# ------------------------------------------------------------------------- build

def _run(args: list[str], env: dict[str, str] | None = None, cwd: Path | None = None,
         log: Path | None = None) -> str:
    if any("curl" in a or "wget" in a or a.startswith(("http:", "https:")) for a in args):
        raise HarnessError("network command prohibited")
    result = subprocess.run(args, capture_output=True, text=True, env=env, cwd=cwd, check=False)
    if log is not None:
        with log.open("a", encoding="utf-8") as stream:
            stream.write(f"$ {' '.join(args)}\n{result.stdout}\n{result.stderr}\n")
    if result.returncode:
        tail = (result.stderr or result.stdout or "command failed").strip()[-4000:]
        raise HarnessError(f"{Path(args[0]).name} failed in {cwd}: {tail}")
    return result.stdout


def _archives(lock: dict[str, Any], root: Path) -> dict[str, tuple[Path, None]]:
    result: dict[str, tuple[Path, None]] = {}
    for name in COMPONENTS:
        source = lock["sources"][name]
        archive = _regular(root / source["archiveFilename"], f"{name} archive")
        if not _within(archive, root) or sha256_file(archive) != source["sha256"]:
            raise HarnessError(f"{name} offline input checksum does not match lock")
        result[name] = (archive, None)
    return result


def _extract(lock: dict[str, Any], archives: dict[str, tuple[Path, None]], dest: Path) -> dict[str, Path]:
    """Extract release tarballs; only in-tree relative symlinks are accepted.

    glib ships ``COPYING -> LICENSES/LGPL-2.1-or-later.txt``; nothing else in
    the locked archives is a link.  Absolute, escaping, hard-link and device
    members are refused before anything is written.
    """
    dest.mkdir(parents=True)
    dest = dest.resolve()
    result: dict[str, Path] = {}
    for name, (archive, _) in archives.items():
        with tarfile.open(archive, "r:*") as tar:
            members = tar.getmembers()
            for member in members:
                target = (dest / member.name).resolve()
                if member.name.startswith("/") or not _within(target, dest) or member.islnk() \
                        or member.isdev():
                    raise HarnessError(f"unsafe {name} archive member {member.name}")
                if member.issym():
                    link = (dest / member.name).parent / member.linkname
                    if Path(member.linkname).is_absolute() or not _within(link.resolve(), dest):
                        raise HarnessError(f"escaping {name} archive symlink {member.name}")
            tar.extractall(dest, members=members, filter="data")
        source = dest / lock["sources"][name]["sourceDirectory"]
        if source.is_symlink() or not source.is_dir():
            raise HarnessError(f"{name} archive source directory missing")
        result[name] = source
    return result


def _toolchain(lock: dict[str, Any]) -> dict[str, Any]:
    env = lock["build"]["environment"]
    tools = {"compiler": Path("/usr/bin/clang"), "make": Path("/usr/bin/make")}
    for name in ("MESON", "NINJA", "PKG_CONFIG"):
        tools[name.lower().replace("_", "")] = Path(env[name])
    resolved: dict[str, Any] = {}
    for name, path in tools.items():
        if not path.is_file():
            raise HarnessError(f"locked build tool is missing: {path}")
        real = path.resolve(strict=True)
        version = _run([str(path), "--version"]).strip().splitlines()[0]
        resolved[name] = {"path": str(path), "resolved": str(real), "version": version}
    sdk = Path(_run(["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path"]).strip())
    version = _run(["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-version"]).strip()
    if version != lock["sdkVersion"] or not sdk.is_dir():
        raise HarnessError(f"locked macOS SDK {lock['sdkVersion']} is unavailable")
    return {"sdk": {"path": str(sdk.resolve()), "version": version}, "tools": resolved}


def _environment(lock: dict[str, Any], root: Path, destdir: Path, prefix: Path,
                 sysdeps: Path, sdk: str) -> dict[str, str]:
    replacements = (
        ("$BUILD_ROOT_PHYSICAL", str(root.resolve())),
        ("$BUILD_DESTDIR", str(destdir)),
        ("$BUILD_PREFIX", str(prefix)),
        ("$BUILD_SYSDEPS", str(sysdeps)),
        ("$SDK_PATH", sdk),
        ("$BUILD_ROOT", str(root)),
    )
    env = _child_environment(lock["build"]["environment"])
    for placeholder, value in replacements:
        env = {key: item.replace(placeholder, value) for key, item in env.items()}
    return env


def _write_sysdeps(sysdeps: Path) -> None:
    """Describe macOS's libffi to Meson; the library itself is a system dylib."""
    pkgconfig = sysdeps / "pkgconfig"
    pkgconfig.mkdir(parents=True)
    (pkgconfig / "libffi.pc").write_text(
        "Name: libffi\nDescription: macOS system libffi\nVersion: 3.4.0\n"
        "Libs: -lffi\nCflags:\n",
        encoding="utf-8",
    )


def _native_file(path: Path, env: dict[str, str], prefix: Path) -> None:
    binaries = {
        "pkg-config": env["PKG_CONFIG"],
        "glib-mkenums": str(prefix / "bin/glib-mkenums"),
        "glib-genmarshal": str(prefix / "bin/glib-genmarshal"),
        "glib-compile-resources": str(prefix / "bin/glib-compile-resources"),
        "glib-compile-schemas": str(prefix / "bin/glib-compile-schemas"),
        "gdbus-codegen": str(prefix / "bin/gdbus-codegen"),
    }
    lines = ["[binaries]"] + [f"{key} = '{value}'" for key, value in binaries.items()]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _build(lock: dict[str, Any], sources: dict[str, Path], root: Path,
           toolchain: dict[str, Any], jobs: int) -> Path:
    destdir = root / "destdir"
    prefix = destdir / LOGICAL_PREFIX.relative_to("/")
    prefix.mkdir(parents=True)
    sysdeps = root / "sysdeps"
    _write_sysdeps(sysdeps)
    env = _environment(lock, root, destdir, prefix, sysdeps, toolchain["sdk"]["path"])
    native = root / "meson-native.ini"
    _native_file(native, env, prefix)
    logs = root / "logs"
    logs.mkdir()
    for name in COMPONENTS:
        spec = lock["build"]["components"][name]
        source = sources[name]
        log = logs / f"{name}.log"
        kind = spec["system"]
        if kind == "meson":
            build = root / f"{name}-build"
            _run([env["MESON"], "setup", str(build), str(source),
                  f"--prefix={LOGICAL_PREFIX}", "--libdir=lib", "--buildtype=release",
                  "--wrap-mode=nofallback", "--native-file", str(native),
                  *spec["arguments"]], env, source, log)
            _run([env["MESON"], "compile", "-C", str(build), "-j", str(jobs)], env, source, log)
            _run([env["MESON"], "install", "-C", str(build), "--no-rebuild",
                  f"--destdir={destdir}"], env, source, log)
        elif kind in ("autotools", "ffmpeg"):
            # Configure in-tree with a relative source path so __FILE__ and
            # FFmpeg's recorded configuration carry no build-root spelling.
            _run(["./configure", f"--prefix={LOGICAL_PREFIX}", *spec["arguments"]], env, source, log)
            _run([env["MAKE"], f"-j{jobs}"], env, source, log)
            _run([env["MAKE"], "install", f"DESTDIR={destdir}"], env, source, log)
        else:
            raise HarnessError(f"{name} has an unknown build system {kind!r}")
        for archive in (prefix / "lib").glob("*.la"):
            archive.unlink()
    return prefix


# ----------------------------------------------------------------------- publish

def _otool_loads(path: Path) -> tuple[str | None, list[str]]:
    ident = [x.strip() for x in _run(["/usr/bin/otool", "-D", str(path)]).splitlines()[1:] if x.strip()]
    loads = [x.strip().split(" (compatibility version", 1)[0]
             for x in _run(["/usr/bin/otool", "-L", str(path)]).splitlines()[1:] if x.strip()]
    identifier = ident[0] if ident else None
    return identifier, [d for d in loads if d != identifier]


def _rpaths(path: Path) -> list[str]:
    values: list[str] = []
    lines = _run(["/usr/bin/otool", "-l", str(path)]).splitlines()
    for index, line in enumerate(lines):
        if line.strip() == "cmd LC_RPATH":
            for detail in lines[index + 1:index + 4]:
                detail = detail.strip()
                if detail.startswith("path "):
                    values.append(detail[5:].split(" (offset ", 1)[0])
                    break
    return values


def _metadata(path: Path, sdk: str) -> dict[str, Any]:
    slices = arm64_macho_slices(_regular(path, "Mach-O"))
    if len(slices) != 1 or slices[0].minimum_macos != (14, 0, 0) or \
            slices[0].sdk_macos != tuple(map(int, sdk.split("."))) + (0,):
        raise HarnessError(f"{path.name} is not a thin ARM64 macOS 14 SDK-pinned Mach-O")
    identifier, deps = _otool_loads(path)
    return {"architecture": "arm64", "minimumMacOS": "14.0.0", "sdkMacOS": sdk + ".0",
            "installName": identifier, "dependencies": sorted(deps),
            "rpaths": _rpaths(path), "sha256": sha256_file(path)}


def _bundled_name(dependency: str, names: set[str]) -> str | None:
    leaf = Path(dependency).name
    if leaf in names:
        return leaf
    return None


def _rewrite(path: Path, *, style: str, dependency_style: str, names: set[str], sdk: str) -> dict[str, Any]:
    before = _metadata(path, sdk)
    command = ["/usr/bin/install_name_tool"]
    if before["installName"] is not None:
        command += ["-id", f"{style}/{path.name}"]
    for dep in before["dependencies"]:
        leaf = _bundled_name(dep, names)
        if leaf is not None:
            command += ["-change", dep, f"{dependency_style}/{leaf}"]
        elif not dep.startswith(SYSTEM_PREFIXES):
            raise HarnessError(f"{path.name} depends on {dep}, outside the bundle and the OS")
    for rpath in before["rpaths"]:
        command += ["-delete_rpath", rpath]
    if len(command) > 1:
        _run(command + [str(path)])
    normalization = _normalize_reproducible_uuid(path)
    after = _metadata(path, sdk)
    return {"preRewrite": before, "postRewrite": after,
            "normalizedUUID": normalization["normalizedUUID"].upper(),
            "signature": normalization["signature"]}


def _closure(prefix: Path, plugins: list[str], roots: list[str]) -> set[str]:
    """Every prefix dylib reachable from the locked plugins and Wine consumers."""
    lib = prefix / "lib"
    pending = [prefix / "lib/gstreamer-1.0" / name for name in plugins]
    pending += [lib / name for name in roots]
    seen: set[str] = set()
    while pending:
        current = pending.pop()
        _, deps = _otool_loads(current)
        for dep in deps:
            if dep.startswith(SYSTEM_PREFIXES):
                continue
            leaf = Path(dep).name
            candidate = lib / leaf
            if not candidate.is_file():
                raise HarnessError(f"{current.name} needs {dep}, which the build did not produce")
            if leaf not in seen:
                seen.add(leaf)
                pending.append(candidate)
    return seen | set(roots)


def _library_source(name: str) -> str:
    if name.startswith("libintl."):
        return "proxy-libintl"
    if name.startswith("libpcre2"):
        return "pcre2"
    if name.startswith(("libglib-", "libgobject-", "libgmodule-", "libgio-", "libgthread-")):
        return "glib"
    if name.startswith(("libav", "libsw")):
        return "ffmpeg"
    if name.startswith(("libgstreamer-", "libgstbase-", "libgstcontroller-", "libgstnet-")):
        return "gstreamer"
    if name.startswith(("libgstcodecparsers-", "libgstmpegts-", "libgstadaptivedemux-",
                        "libgstbadaudio-", "libgstcodecs-")):
        return "gst-plugins-bad"
    if name.startswith("libgst"):
        return "gst-plugins-base"
    raise HarnessError(f"no owning component for {name}")


def _real_file(path: Path) -> Path:
    """Meson/libtool install versioned symlink chains; publish the real file."""
    return path.resolve(strict=True)


def _publish(lock: dict[str, Any], built: Path, sources: dict[str, Path], output: Path,
             toolchain: dict[str, Any], build_root: Path,
             repository_lock: dict[str, Any] | None = None) -> None:
    """Publish one build.  ``lock`` is the variant's effective lock; in record
    mode ``repository_lock`` receives the identities (the base sections for the
    default variant, only the differing entries for ``ffmpeg-patented``)."""
    sdk = lock["sdkVersion"]
    variant = lock["variant"]
    plugins = sorted(lock["plugins"])
    closure = _closure(built, plugins, lock["runtime"]["consumerLibraries"])
    if _RECORD_LOCK and variant == DEFAULT_VARIANT:
        lock["libraries"] = {name: {"source": _library_source(name)} for name in sorted(closure)}
    libraries = sorted(lock["libraries"])
    if closure != set(libraries):
        raise HarnessError(
            "library closure differs from lock: missing "
            f"{sorted(closure - set(libraries))}, unused {sorted(set(libraries) - closure)}"
        )
    stage = Path(tempfile.mkdtemp(prefix="." + output.name + ".tmp-", dir=output.parent))
    try:
        runtime_lib = stage / "runtime" / LIBRARY_RELATIVE
        runtime_plugins = stage / "runtime" / PLUGIN_RELATIVE
        prefix = stage / "prefix"
        for directory in (runtime_lib, runtime_plugins, prefix / "lib/pkgconfig"):
            directory.mkdir(parents=True)
        names = set(libraries)
        transformations: list[dict[str, Any]] = []
        for name in libraries:
            source = _real_file(built / "lib" / name)
            target = runtime_lib / name
            shutil.copyfile(source, target)
            record = _rewrite(target, style="@loader_path", dependency_style="@loader_path",
                              names=names, sdk=sdk)
            transformations.append({"kind": "library", "name": name, **record})
            linker = prefix / "lib" / name
            shutil.copyfile(source, linker)
            _rewrite(linker, style="@rpath", dependency_style="@rpath", names=names, sdk=sdk)
        for name in plugins:
            source = _real_file(built / "lib/gstreamer-1.0" / name)
            target = runtime_plugins / name
            shutil.copyfile(source, target)
            record = _rewrite(target, style="@loader_path", dependency_style=PLUGIN_TO_LIBRARY,
                              names=names, sdk=sdk)
            transformations.append({"kind": "plugin", "name": name, **record})
        # Linker names for Wine's configure (-lgstreamer-1.0, -lavformat, ...).
        for name in libraries:
            shutil.copyfile(prefix / "lib" / name, prefix / "lib" / linker_name(name))
        shutil.copytree(built / "include", prefix / "include", symlinks=False)
        # glibconfig.h lives under lib/, not include/.
        shutil.copytree(built / "lib/glib-2.0", prefix / "lib/glib-2.0", symlinks=False)
        for pc in sorted((built / "lib/pkgconfig").glob("*.pc")):
            text = pc.read_text(encoding="utf-8")
            text = re.sub(r"^prefix=.*$", "prefix=${pcfiledir}/../..", text, flags=re.M)
            text = text.replace(str(LOGICAL_PREFIX), "${prefix}")
            if any(token.decode() in text for token in BUILD_PATH_TOKENS) or str(build_root) in text:
                raise HarnessError(f"published pkg-config file {pc.name} contains a build path")
            (prefix / "lib/pkgconfig" / pc.name).write_text(text, encoding="utf-8")
        (prefix / "lib/pkgconfig/libffi.pc").write_text(
            "Name: libffi\nDescription: macOS system libffi\nVersion: 3.4.0\nLibs: -lffi\nCflags:\n",
            encoding="utf-8",
        )
        for item in transformations:
            payload = (stage / "runtime" / (LIBRARY_RELATIVE if item["kind"] == "library"
                                            else PLUGIN_RELATIVE) / item["name"]).read_bytes()
            leaked = [t.decode() for t in BUILD_PATH_TOKENS if t in payload]
            if leaked or str(build_root).encode() in payload or \
                    str(build_root.resolve()).encode() in payload:
                raise HarnessError(f"{item['name']} retains a build or host path: {leaked}")
        if _RECORD_LOCK:
            assert repository_lock is not None
            overlay = repository_lock["variants"][PATENTED_VARIANT]
            if variant == DEFAULT_VARIANT:
                repository_lock["libraries"] = lock["libraries"]
                overlay["libraries"], overlay["plugins"] = {}, {}
            for item in transformations:
                section_name = "libraries" if item["kind"] == "library" else "plugins"
                post = item["postRewrite"]
                identity = {
                    "source": lock[section_name][item["name"]]["source"],
                    "runtimeSha256": post["sha256"],
                    "normalizedUUID": item["normalizedUUID"],
                    "dependencies": post["dependencies"],
                }
                lock[section_name][item["name"]] = identity
                if variant == DEFAULT_VARIANT:
                    repository_lock[section_name][item["name"]] = identity
                elif repository_lock[section_name][item["name"]] != identity:
                    overlay[section_name][item["name"]] = identity
            if variant == PATENTED_VARIANT and not overlay["libraries"]:
                raise HarnessError("ffmpeg-patented build is identical to the default build")
        else:
            for item in transformations:
                locked = lock["libraries" if item["kind"] == "library" else "plugins"][item["name"]]
                post = item["postRewrite"]
                if post["sha256"] != locked["runtimeSha256"] or \
                        item["normalizedUUID"] != locked["normalizedUUID"] or \
                        post["dependencies"] != locked["dependencies"]:
                    raise HarnessError(f"{item['name']} differs from the locked runtime identity")
        licenses = stage / "licenses"
        for name in COMPONENTS:
            for entry in lock["sources"][name]["licenses"]:
                source = _regular(sources[name] / entry["path"], f"{name} licence")
                if sha256_file(source) != entry["sha256"]:
                    raise HarnessError(f"{name} licence {entry['path']} differs from lock")
                target = licenses / name / entry["path"]
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
        if variant == PATENTED_VARIANT:
            notice = licenses / PATENT_NOTICE
            notice.write_text(patent_notice(lock), encoding="utf-8")
            recorded = lock["variants"][PATENTED_VARIANT]["patentNotice"]
            if _RECORD_LOCK:
                assert repository_lock is not None
                recorded["sha256"] = sha256_file(notice)
                repository_lock["variants"][PATENTED_VARIANT]["patentNotice"] = dict(recorded)
            elif sha256_file(notice) != recorded["sha256"]:
                raise HarnessError("patent notice differs from the locked ffmpeg-patented identity")
        lock_path = stage / EMBEDDED_LOCK
        if repository_lock is not None:
            lock_path.write_text(json.dumps(repository_lock, indent=2, sort_keys=True) + "\n",
                                 encoding="utf-8")
        else:
            shutil.copyfile(DEFAULT_LOCK, lock_path)
        evidence = {
            "schemaVersion": 1,
            "kind": "protonmac-gstreamer-bundle-evidence",
            "stage": "build-input",
            "deployable": False,
            "ffmpegVariant": variant,
            "lock": {"relativePath": EMBEDDED_LOCK, "sha256": sha256_file(lock_path)},
            "sources": {n: {k: lock["sources"][n][k] for k in
                            ("version", "url", "archiveFilename", "sha256", "license")}
                        for n in COMPONENTS},
            "toolchain": toolchain,
            "buildContract": lock["build"],
            "runtimeTransformations": transformations,
            "runtimeTransformationSha256": _canonical(transformations),
            "licenses": _manifest(licenses),
            "runtimeManifest": _manifest(stage / "runtime"),
        }
        (stage / EVIDENCE).write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n",
                                      encoding="utf-8")
        _immutable(stage)
        if output.exists() or output.is_symlink():
            raise HarnessError("output appeared during publication")
        os.rename(stage, output)
    except Exception:
        _unseal(stage)
        shutil.rmtree(stage, ignore_errors=True)
        raise


def _variant_of(evidence_path: Path) -> str:
    variant = json.loads(_regular(evidence_path, "evidence").read_text()).get("ffmpegVariant")
    if variant not in VARIANTS:
        raise HarnessError(f"evidence names an unknown FFmpeg variant {variant!r}")
    return variant


def fixed_length_build_root(work_parent: Path, length: int) -> Path:
    """A fresh build root whose absolute spelling always has ``length`` bytes.

    Meson links every in-tree library with absolute build-directory
    ``LC_RPATH``s and strips them at install time, but ``__TEXT`` was already
    laid out after the longer load commands.  ``-ffile-prefix-map`` cannot fix
    that: the section offsets, and therefore every locked sha256, depended on
    the length of the build path (a clean candidate under ``candidates/<name>``
    failed with ``libgio-2.0.0.dylib differs from the locked runtime
    identity``).  A constant-length, symlink-free root makes the published
    bytes independent of where the build runs.
    """
    work_parent = work_parent.absolute()
    if work_parent.resolve() != work_parent:
        raise HarnessError(f"work root must be a canonical path without symlinks: {work_parent}")
    prefix = str(work_parent / "protonmac-gstreamer-") + secrets.token_hex(4)
    if len(prefix) + 1 > length:
        raise HarnessError(f"work root {work_parent} is too long for the {length}-byte build root")
    root = Path(prefix + "_" * (length - len(prefix)))
    if len(str(root)) != length or root.exists():
        raise HarnessError("could not allocate the fixed-length build root")
    return root


def linker_name(name: str) -> str:
    """``-l`` spelling of a versioned dylib: drop only the trailing soversion.

    ``libgstreamer-1.0.0.dylib`` -> ``libgstreamer-1.0.dylib`` (``-lgstreamer-1.0``),
    ``libpcre2-8.0.dylib`` -> ``libpcre2-8.dylib``, ``libavcodec.63.dylib`` ->
    ``libavcodec.dylib``.  Stripping every numeric component produced
    ``libgstreamer-1.dylib``, so Wine's ``gst_pad_new`` link test failed and
    configure silently built Wine without winegstreamer (core0228).
    """
    match = re.fullmatch(r"(lib.+)\.[0-9]+\.dylib", name)
    if not match:
        raise HarnessError(f"{name} is not a versioned dylib")
    return match.group(1) + ".dylib"


LINK_SMOKE = r"""
#include <gst/gst.h>
#include <gst/video/video.h>
#include <gst/audio/audio.h>
#include <gst/tag/tag.h>
#include <libavformat/avformat.h>
#include <libavcodec/avcodec.h>
int main(void) {
    return gst_pad_new(NULL, GST_PAD_SRC) == NULL && gst_video_format_to_string(GST_VIDEO_FORMAT_NV12) &&
           gst_audio_format_to_string(GST_AUDIO_FORMAT_S16) && gst_tag_get_language_name(NULL) &&
           avformat_version() && avcodec_version() ? 0 : 0;
}
"""


def link_smoke(prefix: Path) -> None:
    """Compile and link against the published prefix exactly as Wine's configure does.

    Uses pkg-config over ``prefix/lib/pkgconfig`` only, for every module
    ``winegstreamer`` (gstreamer-1.0, -video, -audio, -tag) and ``winedmo``
    (libavformat, libavcodec, libavutil) need.
    """
    env = {"PATH": "/usr/bin:/bin:/opt/homebrew/bin", "PKG_CONFIG_LIBDIR": str(prefix / "lib/pkgconfig"),
           "PKG_CONFIG_PATH": ""}
    pkg_config = "/opt/homebrew/bin/pkg-config"
    modules = ["gstreamer-1.0", "gstreamer-video-1.0", "gstreamer-audio-1.0", "gstreamer-tag-1.0",
               "libavformat", "libavcodec", "libavutil"]
    flags = subprocess.run([pkg_config, "--cflags", "--libs", *modules], capture_output=True, text=True,
                           env=env, check=False)
    if flags.returncode:
        raise HarnessError(f"prefix pkg-config failed: {flags.stderr.strip()[-500:]}")
    with tempfile.TemporaryDirectory(prefix="protonmac-gst-link-") as temp:
        source = Path(temp) / "smoke.c"
        source.write_text(LINK_SMOKE, encoding="utf-8")
        result = subprocess.run(["/usr/bin/clang", "-arch", "arm64", "-mmacosx-version-min=14.0",
                                 str(source), "-o", str(Path(temp) / "smoke"), *flags.stdout.split()],
                                capture_output=True, text=True, check=False)
        if result.returncode:
            raise HarnessError("Wine cannot link the published prefix: "
                               + (result.stderr or result.stdout).strip()[-1500:])


def _unseal(root: Path) -> None:
    if not root.exists():
        return
    for path in sorted(root.rglob("*"), key=lambda p: len(p.parts), reverse=True):
        if not path.is_symlink():
            path.chmod(0o755 if path.is_dir() else 0o644)
    root.chmod(0o755)


# ---------------------------------------------------------------------- validate

def _verify_artifact(path: Path, locked: dict[str, Any], *, runtime: Path | None = None,
                     signing_manifest: dict | None = None) -> None:
    if path.is_symlink() or not path.is_file() or path.lstat().st_nlink != 1:
        raise HarnessError(f"{path.name} is not a regular single-link file")
    if sha256_file(path) != locked["runtimeSha256"]:
        if runtime is None:
            raise HarnessError(f"{path.name} differs from lock")
        from dependency_signing_bundle import verify_artifact
        verify_artifact(runtime, path.relative_to(runtime).as_posix(), locked["runtimeSha256"],
                        manifest=signing_manifest)
    payload, offset, _, _ = _macho_uuid_layout(path)
    if _format_uuid(payload[offset:offset + 16]) != locked["normalizedUUID"]:
        raise HarnessError(f"{path.name} UUID differs from lock")
    _, deps = _otool_loads(path)
    if sorted(deps) != locked["dependencies"] or _rpaths(path):
        raise HarnessError(f"{path.name} load commands differ from lock")
    _run(["/usr/bin/codesign", "--verify", "--strict", str(path)])


def smoke(runtime_root: Path, lock: dict[str, Any], registry: Path) -> dict[str, Any]:
    """Load the bundle in a clean child with no host library or plugin path."""
    library = runtime_root / LIBRARY_RELATIVE
    plugins = runtime_root / PLUGIN_RELATIVE
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(registry.parent),
        "DYLD_LIBRARY_PATH": str(library),
        "DYLD_FALLBACK_LIBRARY_PATH": str(library),
        "GST_PLUGIN_SYSTEM_PATH_1_0": str(plugins),
        "GST_PLUGIN_PATH_1_0": "",
        "GST_REGISTRY_1_0": str(registry),
        "GST_REGISTRY_FORK": "no",
    }
    env["GST_PLUGIN_FEATURE_RANK"] = lock["runtime"]["environment"]["GST_PLUGIN_FEATURE_RANK"]
    code = r"""
import ctypes, json, sys
lib, elements, forbidden, decoders = sys.argv[1], *map(json.loads, sys.argv[2:5])
gst = ctypes.CDLL(lib + "/libgstreamer-1.0.0.dylib")
avc = ctypes.CDLL(lib + "/libavcodec.63.dylib")
avc.avcodec_license.restype = ctypes.c_char_p
avc.avcodec_find_decoder_by_name.restype = ctypes.c_void_p
avc.avcodec_find_decoder_by_name.argtypes = [ctypes.c_char_p]
gst.gst_init(None, None)
gst.gst_element_factory_find.restype = ctypes.c_void_p
gst.gst_element_factory_find.argtypes = [ctypes.c_char_p]
gst.gst_plugin_feature_get_rank.restype = ctypes.c_uint
gst.gst_plugin_feature_get_rank.argtypes = [ctypes.c_void_p]
missing = [e for e in elements if not gst.gst_element_factory_find(e.encode())]
present = [e for e in forbidden if gst.gst_element_factory_find(e.encode())]
ffmpeg = [d for d in decoders if avc.avcodec_find_decoder_by_name(d.encode())]
ranks = {}
for name in ("vtdec_hw", "vtdec", "avdec_h264", "avdec_aac", "avdec_aac_at"):
    factory = gst.gst_element_factory_find(name.encode())
    if factory:
        ranks[name] = gst.gst_plugin_feature_get_rank(factory)
libc = ctypes.CDLL(None)
libc._dyld_image_count.restype = ctypes.c_uint32
libc._dyld_get_image_name.restype = ctypes.c_char_p
images = [libc._dyld_get_image_name(i).decode() for i in range(libc._dyld_image_count())]
print(json.dumps({"missing": missing, "forbiddenPresent": present, "encumberedDecoders": ffmpeg,
                  "ranks": ranks, "ffmpegLicense": avc.avcodec_license().decode(),
                  "images": images}))
"""
    # The opt-in variant may pull further encumbered decoders in through
    # FFmpeg's own dependencies (mpeg4 selects h263); only the default build
    # must be provably free of them.
    allowed = set(PATENT_ENCUMBERED_DECODERS) if lock["variant"] == PATENTED_VARIANT else set()
    result = subprocess.run(
        ["/usr/bin/python3", "-c", code, str(library),
         json.dumps(lock["runtime"]["requiredElements"]),
         json.dumps(lock["runtime"]["forbiddenElements"]),
         json.dumps(sorted(PATENT_ENCUMBERED_DECODERS - allowed))],
        capture_output=True, text=True, env=env, check=False,
    )
    if result.returncode:
        raise HarnessError("GStreamer smoke failed: " + (result.stderr or result.stdout)[-2000:])
    report = json.loads(result.stdout.strip().splitlines()[-1])
    foreign = [i for i in report["images"] if i.startswith(("/opt/homebrew", "/usr/local"))]
    if report["missing"]:
        raise HarnessError(f"GStreamer smoke: missing element factories {report['missing']}")
    if report["forbiddenPresent"] or report["encumberedDecoders"]:
        raise HarnessError("GStreamer smoke: patent-encumbered decoders outside the opt-in "
                           f"variant: {report['forbiddenPresent'] + report['encumberedDecoders']}")
    ranks = report["ranks"]
    if not ranks.get("vtdec_hw", 0) > max(ranks.get("avdec_h264", 0), ranks.get("vtdec", 0)) or \
            not ranks.get("avdec_aac_at", 0) > ranks.get("avdec_aac", 0):
        raise HarnessError(f"GStreamer smoke: Apple decoders are not preferred: {ranks}")
    if report["ffmpegLicense"] != FFMPEG_LICENSE:
        raise HarnessError(f"FFmpeg licence is {report['ffmpegLicense']!r}, not {FFMPEG_LICENSE!r}")
    if foreign:
        raise HarnessError(f"GStreamer smoke loaded host libraries: {foreign}")
    bundled = [i for i in report["images"] if i.startswith(str(runtime_root.resolve()))
               or i.startswith(str(runtime_root))]
    return {"variant": lock["variant"], "elements": lock["runtime"]["requiredElements"],
            "ranks": ranks, "ffmpegLicense": report["ffmpegLicense"],
            "bundledImagesLoaded": len(bundled), "hostImagesLoaded": foreign}


def validate_output(output: Path, repository_lock: Path = DEFAULT_LOCK) -> list[str]:
    try:
        root = _safe_root(output, "output")
        lock = effective_lock(_load_lock(repository_lock), _variant_of(root / EVIDENCE))
        if {p.name for p in root.iterdir()} != {"prefix", "runtime", "licenses", EMBEDDED_LOCK, EVIDENCE}:
            raise HarnessError("output contains unexpected top-level entries")
        if sha256_file(_regular(root / EMBEDDED_LOCK, "embedded lock")) != sha256_file(DEFAULT_LOCK):
            raise HarnessError("embedded lock differs")
        _validate_tree(root / "runtime", root / "licenses", root / EVIDENCE, lock)
        with tempfile.TemporaryDirectory(prefix="protonmac-gst-smoke-") as temp:
            smoke(root / "runtime", lock, Path(temp) / "registry.bin")
        link_smoke(root / "prefix")
        _validate_immutable(root)
    except (HarnessError, OSError, json.JSONDecodeError) as exc:
        return [str(exc)]
    return []


def _validate_tree(runtime: Path, licenses: Path, evidence_path: Path, lock: dict[str, Any],
                   *, signing_manifest: dict | None = None) -> None:
    evidence = json.loads(_regular(evidence_path, "evidence").read_text())
    if evidence.get("kind") != "protonmac-gstreamer-bundle-evidence" or \
            evidence.get("lock", {}).get("sha256") != sha256_file(DEFAULT_LOCK) or \
            evidence.get("buildContract") != lock["build"] or \
            evidence.get("runtimeTransformationSha256") != _canonical(evidence.get("runtimeTransformations")):
        raise HarnessError("evidence binding differs")
    library = runtime / LIBRARY_RELATIVE
    plugins = runtime / PLUGIN_RELATIVE
    for name, item in lock["libraries"].items():
        _verify_artifact(library / name, item, runtime=runtime, signing_manifest=signing_manifest)
    for name, item in lock["plugins"].items():
        _verify_artifact(plugins / name, item, runtime=runtime, signing_manifest=signing_manifest)
    if {p.name for p in plugins.iterdir()} != set(lock["plugins"]):
        raise HarnessError("plugin directory contains unlocked plugins")
    for name in COMPONENTS:
        for entry in lock["sources"][name]["licenses"]:
            if sha256_file(_regular(licenses / name / entry["path"], "licence")) != entry["sha256"]:
                raise HarnessError(f"{name} licence differs from lock")
    _check_licence_notice(licenses, lock)


def _check_licence_notice(licenses: Path, lock: dict[str, Any]) -> None:
    """Only the ffmpeg-patented variant ships the (locked) patent notice."""
    notice = licenses / PATENT_NOTICE
    if lock["variant"] == PATENTED_VARIANT:
        if sha256_file(_regular(notice, "patent notice")) != \
                lock["variants"][PATENTED_VARIANT]["patentNotice"]["sha256"]:
            raise HarnessError("patent notice differs from lock")
    elif notice.exists() or notice.is_symlink():
        raise HarnessError("the default variant must not ship the patent notice")
    expected = {PATENT_NOTICE} if lock["variant"] == PATENTED_VARIANT else set()
    extra = {p.name for p in licenses.iterdir() if p.is_file() or p.is_symlink()} - expected
    if extra:
        raise HarnessError(f"licence tree contains unlocked files: {sorted(extra)}")


# ----------------------------------------------------------------------- install

def _product(root: Path, relative: Path) -> Path:
    path = root / relative
    for ancestor in [root, *[root.joinpath(*relative.parts[:i]) for i in range(1, len(relative.parts) + 1)]]:
        if ancestor.is_symlink():
            raise HarnessError(f"destination contains a symlink: {ancestor}")
    if not _within(path.resolve(strict=False), root.resolve()):
        raise HarnessError("destination escapes the install root")
    return path


def install(materialization: Path, root: Path, repository_lock: Path = DEFAULT_LOCK) -> None:
    """Copy the published bundle into a Wine install (or runtime) root."""
    errors = validate_output(materialization, repository_lock)
    if errors:
        raise HarnessError("materialization validation failed: " + "; ".join(errors))
    lock = effective_lock(_load_lock(repository_lock), _variant_of(materialization / EVIDENCE))
    root = _safe_root(root, "install root")
    library = _product(root, LIBRARY_RELATIVE)
    plugins = _product(root, PLUGIN_RELATIVE)
    provenance = _product(root, PROVENANCE_RELATIVE)
    licenses = _product(root, LICENSE_RELATIVE)
    if not library.is_dir():
        raise HarnessError("install root lacks lib/wine/aarch64-unix")
    targets = [library / n for n in lock["libraries"]]
    if plugins.exists() or provenance.exists() or licenses.exists() or any(t.exists() for t in targets):
        raise HarnessError("install root already contains a GStreamer bundle destination")
    for target in targets:
        shutil.copyfile(materialization / "runtime" / LIBRARY_RELATIVE / target.name, target)
        target.chmod(0o444)
    shutil.copytree(materialization / "runtime" / PLUGIN_RELATIVE, plugins, symlinks=False)
    shutil.copytree(materialization / "licenses", licenses, symlinks=False)
    provenance.mkdir(parents=True)
    for name in (EMBEDDED_LOCK, EVIDENCE):
        shutil.copyfile(materialization / name, provenance / name)
    # Wine links winegstreamer.so/winedmo.so with the bundle's pkg-config
    # flags, which carry an absolute -rpath into the build prefix.  The
    # consumers already carry @loader_path/, where the bundle is installed, so
    # the build-tree rpath is dead weight and a host path in the runtime.
    for consumer in WINE_CONSUMERS:
        path = library / consumer
        if not path.is_file():
            continue
        absolute = [r for r in _rpaths(path) if not r.startswith("@")]
        if not absolute:
            continue
        if "@loader_path/" not in _rpaths(path):
            raise HarnessError(f"{consumer} has no @loader_path/ rpath to replace {absolute}")
        command = ["/usr/bin/install_name_tool"]
        for rpath in absolute:
            command += ["-delete_rpath", rpath]
        mode = stat.S_IMODE(path.stat().st_mode)
        path.chmod(mode | stat.S_IWUSR)
        try:
            _run(command + [str(path)])
            _ad_hoc_sign(path)
        finally:
            path.chmod(mode)
    for tree in (plugins, provenance, licenses):
        _immutable(tree)
    errors = validate_installed(root, repository_lock)
    if errors:
        raise HarnessError("installed GStreamer bundle is invalid: " + "; ".join(errors))


def validate_installed(root: Path, repository_lock: Path = DEFAULT_LOCK,
                       *, signing_manifest: dict | None = None) -> list[str]:
    try:
        root = _safe_root(root, "install root")
        provenance = _product(root, PROVENANCE_RELATIVE)
        lock = effective_lock(_load_lock(repository_lock), _variant_of(provenance / EVIDENCE))
        if sha256_file(_regular(provenance / EMBEDDED_LOCK, "installed lock")) != sha256_file(DEFAULT_LOCK):
            raise HarnessError("installed lock differs")
        _validate_tree(root, _product(root, LICENSE_RELATIVE), provenance / EVIDENCE, lock,
                       signing_manifest=signing_manifest)
        for consumer in WINE_CONSUMERS:
            path = root / LIBRARY_RELATIVE / consumer
            if not path.is_file():
                # Fail closed: a Wine configured without GStreamer/FFmpeg has
                # no Media Foundation decoding at all (core0228).
                raise HarnessError(f"Wine install lacks {consumer}; its media backend was not built")
            _, deps = _otool_loads(path)
            external = [d for d in deps if d.startswith("/") and not d.startswith(SYSTEM_PREFIXES)]
            absolute_rpaths = [r for r in _rpaths(path) if not r.startswith("@")]
            if external or absolute_rpaths:
                raise HarnessError(f"{consumer} still links host libraries: {external + absolute_rpaths}")
        with tempfile.TemporaryDirectory(prefix="protonmac-gst-smoke-") as temp:
            smoke(root, lock, Path(temp) / "registry.bin")
    except (HarnessError, OSError, json.JSONDecodeError) as exc:
        return [str(exc)]
    return []


def manifest_section(root: Path, repository_lock: Path = DEFAULT_LOCK,
                     *, signing_manifest: dict | None = None) -> dict[str, Any]:
    """The ``nativeGStreamerBundle`` declaration for ProtonMacRuntime.json.

    Mirrors ``GStreamerBundleManifest`` in
    ``Sources/ProtonMacCore/Runtime/GStreamerBundle.swift``.
    """
    errors = validate_installed(root, repository_lock, signing_manifest=signing_manifest)
    if errors:
        raise HarnessError("installed GStreamer bundle is invalid: " + "; ".join(errors))
    lock = effective_lock(_load_lock(repository_lock),
                          _variant_of(root / PROVENANCE_RELATIVE / EVIDENCE))
    components = []
    for kind, section, relative in (("library", "libraries", LIBRARY_RELATIVE),
                                    ("plugin", "plugins", PLUGIN_RELATIVE)):
        for name in sorted(lock[section]):
            path = relative / name
            components.append({"name": name, "kind": kind, "relativePath": str(path),
                               "sha256": sha256_file(root / path)})
    return {
        "schemaVersion": 1,
        "libraryRelativePath": str(LIBRARY_RELATIVE),
        "pluginRelativePath": str(PLUGIN_RELATIVE),
        "lockRelativePath": str(PROVENANCE_RELATIVE / EMBEDDED_LOCK),
        "lockSha256": sha256_file(root / PROVENANCE_RELATIVE / EMBEDDED_LOCK),
        "evidenceRelativePath": str(PROVENANCE_RELATIVE / EVIDENCE),
        "evidenceSha256": sha256_file(root / PROVENANCE_RELATIVE / EVIDENCE),
        "components": components,
    }


def _refresh_runtime_metadata(root: Path, section: dict[str, Any]) -> None:
    """Scratch retrofit only: declare the bundle and re-hash CHECKSUMS.sha256."""
    manifest_path = root / "ProtonMacRuntime.json"
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["nativeGStreamerBundle"] = section
        manifest.setdefault("provenance", {}).update({
            "nativeGStreamerLockFile": section["lockRelativePath"],
            "nativeGStreamerLockSha256": section["lockSha256"],
            "nativeGStreamerEvidenceFile": section["evidenceRelativePath"],
            "nativeGStreamerEvidenceSha256": section["evidenceSha256"],
        })
        mode = stat.S_IMODE(manifest_path.stat().st_mode)
        manifest_path.chmod(mode | stat.S_IWUSR)
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        manifest_path.chmod(mode)
    checksums = root / "CHECKSUMS.sha256"
    if checksums.is_file():
        files = {p.relative_to(root).as_posix(): p for p in root.rglob("*")
                 if p.is_file() and not p.is_symlink()}
        rows = [f"{sha256_file(files[relative])}  {relative}" for relative in sorted(files)
                if relative != "CHECKSUMS.sha256"]
        mode = stat.S_IMODE(checksums.stat().st_mode)
        checksums.chmod(mode | stat.S_IWUSR)
        checksums.write_text("\n".join(rows) + "\n", encoding="utf-8")
        checksums.chmod(mode)


def retrofit_consumers(root: Path, repository_lock: Path = DEFAULT_LOCK) -> list[dict[str, Any]]:
    """Point an already-built Wine's media unix libraries at the bundle.

    Only for a runtime *copy* built before this bundle existed: Homebrew
    GStreamer/FFmpeg edges become ``@loader_path`` edges into the same
    directory and Homebrew LC_RPATHs are removed.  A fresh Wine build links the
    published prefix and needs none of this.
    """
    lock = _load_lock(repository_lock)
    root = _safe_root(root, "runtime root")
    if _within(root.resolve(), LIVE_ROOT.resolve()):
        raise HarnessError("refusing to retrofit a live or pinned runtime")
    names = set(lock["libraries"])
    records = []
    for consumer in WINE_CONSUMERS:
        path = _product(root, LIBRARY_RELATIVE / consumer)
        if not path.is_file():
            continue
        _, deps = _otool_loads(path)
        command = ["/usr/bin/install_name_tool"]
        for dep in deps:
            if dep.startswith(("/opt/homebrew/", "/usr/local/")):
                leaf = Path(dep).name
                if leaf not in names:
                    raise HarnessError(f"{consumer} needs {dep}, which the bundle does not provide")
                command += ["-change", dep, f"@loader_path/{leaf}"]
        for rpath in _rpaths(path):
            if not rpath.startswith("@"):
                command += ["-delete_rpath", rpath]
        mode = stat.S_IMODE(path.stat().st_mode)
        path.chmod(mode | stat.S_IWUSR)
        try:
            if len(command) > 1:
                _run(command + [str(path)])
            signature = _ad_hoc_sign(path)
        finally:
            path.chmod(mode)
        records.append({"consumer": consumer, "sha256": sha256_file(path), "signature": signature,
                        "dependencies": sorted(_otool_loads(path)[1]), "rpaths": _rpaths(path)})
    return records


# -------------------------------------------------------------------------- main

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source-archive-directory", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--work-root", type=Path,
                        help="build under this existing directory (default: beside --output)")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    parser.add_argument("--emit-lock", type=Path)
    parser.add_argument("--ffmpeg-patented", action="store_true",
                        help="also build FFmpeg's patent-encumbered decoders (opt-in variant; "
                             "build.sh --gstreamer-ffmpeg-patented)")
    parser.add_argument("--validate", action="store_true")
    parser.add_argument("--install-wine-runtime", type=Path)
    parser.add_argument("--validate-wine-runtime", type=Path)
    parser.add_argument("--retrofit-runtime", type=Path,
                        help="install into a scratch runtime copy and relink its media unix libraries")
    args = parser.parse_args()
    modes = [args.validate, args.install_wine_runtime, args.validate_wine_runtime, args.retrofit_runtime]
    if sum(bool(m) for m in modes) > 1:
        parser.error("modes are mutually exclusive")
    if args.install_wine_runtime:
        if not args.output:
            parser.error("--install-wine-runtime requires --output")
        install(args.output, args.install_wine_runtime, args.lock)
        return 0
    if args.retrofit_runtime:
        if not args.output:
            parser.error("--retrofit-runtime requires --output")
        root = args.retrofit_runtime
        if _within(root.expanduser().resolve(), LIVE_ROOT.resolve()):
            raise HarnessError("refusing to retrofit a live or pinned runtime")
        records = retrofit_consumers(root, args.lock)
        library = root / LIBRARY_RELATIVE
        mode = stat.S_IMODE(library.stat().st_mode)
        library.chmod(mode | stat.S_IWUSR)
        try:
            install(args.output, root, args.lock)
        finally:
            library.chmod(mode)
        section = manifest_section(root, args.lock)
        _refresh_runtime_metadata(root, section)
        print(json.dumps({"retrofit": records, "nativeGStreamerBundle": {
            k: section[k] for k in ("lockSha256", "evidenceSha256")},
            "components": len(section["components"])}, indent=2))
        return 0
    if args.validate_wine_runtime:
        errors = validate_installed(args.validate_wine_runtime, args.lock)
        print(json.dumps({"valid": not errors, "errors": errors}))
        return 0 if not errors else 1
    if args.validate:
        if not args.output:
            parser.error("--validate requires --output")
        errors = validate_output(args.output, args.lock)
        print(json.dumps({"valid": not errors, "errors": errors}))
        return 0 if not errors else 1
    if not args.output or not args.source_archive_directory or args.jobs < 1:
        parser.error("--source-archive-directory, --output and positive --jobs are required")
    global _RECORD_LOCK
    _RECORD_LOCK = args.emit_lock is not None
    repository_lock = _load_lock(args.lock, allow_unrecorded=_RECORD_LOCK)
    variant = PATENTED_VARIANT if args.ffmpeg_patented else DEFAULT_VARIANT
    lock = effective_lock(repository_lock, variant)
    archives_root = _safe_root(args.source_archive_directory, "source archive directory")
    output = args.output.expanduser().absolute()
    if output.exists() or output.is_symlink():
        raise HarnessError("refusing existing output")
    _safe_root(output, "output", must_exist=False)
    if _within(output.resolve(), archives_root) or _within(archives_root, output.resolve()):
        raise HarnessError("output and archives must not be nested")
    archives = _archives(lock, archives_root)
    toolchain = _toolchain(lock)
    work_parent = (args.work_root or output.parent).expanduser().absolute()
    if " " in str(work_parent):
        raise HarnessError("FFmpeg and Meson builds need a build root without spaces")
    build_root = fixed_length_build_root(work_parent, lock["build"]["buildRootLength"])
    build_root.mkdir()
    try:
        sources = _extract(lock, archives, build_root / "sources")
        try:
            built = _build(lock, sources, build_root, toolchain, args.jobs)
        except HarnessError:
            kept = work_parent / (output.name + ".failed-logs")
            if (build_root / "logs").is_dir() and not kept.exists():
                shutil.copytree(build_root / "logs", kept)
            raise
        _publish(lock, built, sources, output, toolchain, build_root,
                 repository_lock if _RECORD_LOCK else None)
    finally:
        _unseal(build_root)
        shutil.rmtree(build_root, ignore_errors=True)
    if _RECORD_LOCK:
        args.emit_lock.write_text(json.dumps(repository_lock, indent=2, sort_keys=True) + "\n",
                                  encoding="utf-8")
        print(json.dumps({"emittedLock": str(args.emit_lock)}, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except HarnessError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)
