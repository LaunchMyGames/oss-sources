#!/usr/bin/env python3
"""Build and install a pinned, hash-locked SDL2 for Wine's winebus.sys.

winebus.so is compiled with its SDL backend (``bus_sdl.c``) and loads SDL at
run time with ``dlopen("libSDL2-2.0.0.dylib")``.  The runtime never shipped
that library, so on a user's Mac the SDL backend silently fails ("could not
load libSDL2-2.0.0.dylib") and controllers reach games only through the raw
IOHID backend: only Xbox-VID pads become XInput gamepads, PlayStation /
Switch / generic pads are DirectInput-only and lose rumble mapping.

This tool builds SDL2 from the upstream release tarball (no network, the
archive is an input checked against the lock) with only the subsystems
winebus uses (joystick, game controller, haptic, sensor, HIDAPI; no video,
audio or render), twice, in independent trees, and refuses to publish unless
both builds are byte-identical after the shared UUID normalization.  The
published dylib is rewritten to ``@loader_path/libSDL2-2.0.0.dylib`` and
ad-hoc signed; dyld resolves winebus.so's bare-leaf dlopen through
winebus.so's ``@loader_path/`` LC_RPATH, so it must sit next to winebus.so in
``lib/wine/aarch64-unix``.

The build prefix (headers, ``sdl2.pc``) is published too, so Wine's configure
can take SDL2 from the locked tree instead of whatever Homebrew provides.

Modes (mirroring materialize_wine_build_dependencies.py)::

    --source-archive-directory D --output O   build twice, verify, publish O
    --validate --output O                     re-check a publication
    --install-wine-runtime W --output O       copy into a Wine install
    --validate-wine-runtime W                 re-check an installed copy
    --emit-lock P                             SDK re-baseline (records hashes)
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from _harness import HarnessError, sha256_file  # noqa: E402
from macho_reproducibility import _ad_hoc_sign, _normalize_reproducible_uuid  # noqa: E402
from materialize_wine_build_dependencies import (  # noqa: E402
    _canonical, _child_environment, _metadata, _product_path, _regular, _run,
    _safe_product_root, _signature, _toolchain, _tree_manifest, _within,
)

ROOT = SCRIPT_DIR.parents[1]
DEFAULT_LOCK = ROOT / "Config/arm64ec-fex/ProtonMacSDL2Bundle.lock.json"
EMBEDDED_LOCK = DEFAULT_LOCK.name
EVIDENCE = "SDL2BundleEvidence.json"
LOCK_KIND = "protonmac-sdl2-bundle-lock"
EVIDENCE_KIND = "protonmac-sdl2-bundle-evidence"
EXPECTED_SDK_VERSION = "26.5"
WINE_RUNTIME_RELATIVE = Path("lib/wine/aarch64-unix")
WINE_PROVENANCE_RELATIVE = Path("share/protonmac/sdl2")
WINE_LICENSE_RELATIVE = Path("share/licenses/protonmac-sdl2")
# The consumer: the soname winebus.so dlopens must be the file we ship.
CONSUMER = "winebus.so"
LIVE_ROOT = Path.home() / "Library/Application Support/ProtonMac/Runtimes"
COMMON = [
    "-G", "Unix Makefiles", "-DCMAKE_MAKE_PROGRAM=/usr/bin/make",
    "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_OSX_ARCHITECTURES=arm64",
    "-DCMAKE_OSX_DEPLOYMENT_TARGET=14.0", "-DCMAKE_C_COMPILER=/usr/bin/clang",
    "-DCMAKE_OBJC_COMPILER=/usr/bin/clang",
    "-DCMAKE_C_FLAGS_RELEASE=-O2 -DNDEBUG -ffile-prefix-map=$BUILD_ROOT=/protonmac/sdl2/build",
    "-DCMAKE_OBJC_FLAGS_RELEASE=-O2 -DNDEBUG -ffile-prefix-map=$BUILD_ROOT=/protonmac/sdl2/build",
    "-DCMAKE_SHARED_LINKER_FLAGS=-Wl,-reproducible",
    "-DCMAKE_INSTALL_NAME_DIR=@rpath", "-DCMAKE_BUILD_WITH_INSTALL_NAME_DIR=ON",
    "-DCMAKE_SKIP_BUILD_RPATH=TRUE", "-DCMAKE_IGNORE_PREFIX_PATH=/opt/homebrew;/usr/local",
    "-DPKG_CONFIG_EXECUTABLE=/usr/bin/false",
]
# Only what winebus's bus_sdl.c initialises (SDL_INIT_GAMECONTROLLER |
# SDL_INIT_HAPTIC, which pull in joystick + events), plus sensors for
# DualShock/DualSense motion and HIDAPI for the vendor pad drivers.
SDL2 = [
    "-DSDL_SHARED=ON", "-DSDL_STATIC=OFF", "-DSDL_TEST=OFF", "-DSDL_RPATH=OFF",
    "-DSDL_AUDIO=OFF", "-DSDL_VIDEO=OFF", "-DSDL_RENDER=OFF", "-DSDL_POWER=OFF",
    "-DSDL_LOCALE=OFF", "-DSDL_MISC=OFF", "-DSDL_JOYSTICK=ON", "-DSDL_HAPTIC=ON",
    "-DSDL_SENSOR=ON", "-DSDL_HIDAPI=ON", "-DSDL_HIDAPI_LIBUSB=OFF",
]
ENVIRONMENT = {"LANG": "C", "LC_ALL": "C", "MACOSX_DEPLOYMENT_TARGET": "14.0", "SOURCE_DATE_EPOCH": "0", "ZERO_AR_DATE": "1"}
BUILD_CONTRACT = {"commonCMakeArguments": COMMON, "environment": ENVIRONMENT, "sdl2CMakeArguments": SDL2,
                  "independentBuildCount": 2, "uuidNormalization": "sha256-zero-uuid-and-code-signature-v1"}
SOURCE_KEYS = {
    "version", "url", "archiveFilename", "sha256", "sourceDirectory", "artifactFilename",
    "destinationFilename", "preRewriteInstallName", "postRewriteInstallName",
    "preRewriteDependencies", "postRewriteDependencies", "normalizedBuildSha256",
    "normalizedUUID", "runtimeSha256", "license", "ignoredArchiveSymlinkPrefix",
}
_RECORD_LOCK = False


def validate_lock(lock: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    identity = {"schemaVersion": 1, "kind": LOCK_KIND, "stage": "build-input", "deployable": False,
                "architecture": "arm64", "minimumMacOS": "14.0", "sdkVersion": EXPECTED_SDK_VERSION}
    if set(lock) != {*identity, "build", "source"} or any(lock.get(k) != v for k, v in identity.items()):
        errors.append("top-level contract is invalid")
    if lock.get("build") != BUILD_CONTRACT:
        errors.append("build contract is invalid")
    source = lock.get("source")
    if not isinstance(source, dict) or set(source) != SOURCE_KEYS:
        return errors + ["source contract keys are invalid"]
    if not isinstance(source["sha256"], str) or len(source["sha256"]) != 64:
        errors.append("source sha256 is invalid")
    if source["destinationFilename"] != "libSDL2-2.0.0.dylib" or source["postRewriteInstallName"] != "@loader_path/libSDL2-2.0.0.dylib":
        errors.append("runtime destination must be winebus's soname next to winebus.so")
    if any(dep.startswith(("/opt/", "/usr/local/", "@rpath/")) for dep in source["postRewriteDependencies"]):
        errors.append("runtime dependencies must be system-only")
    lic = source["license"]
    if not isinstance(lic, dict) or set(lic) != {"spdx", "sourceRelativePath", "sha256"} or lic["spdx"] != "Zlib":
        errors.append("licence record is invalid")
    return errors


def _load_lock(path: Path) -> dict[str, Any]:
    selected = _regular(path, "lock")
    if sha256_file(selected) != sha256_file(_regular(DEFAULT_LOCK, "repository lock")):
        raise HarnessError("selected lock differs from repository lock")
    try:
        lock = json.loads(selected.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise HarnessError(f"invalid lock: {exc}") from exc
    errors = validate_lock(lock)
    if errors:
        raise HarnessError("invalid lock: " + "; ".join(errors))
    return lock


def _paths(archives: Path, output: Path) -> tuple[Path, Path]:
    if archives.is_symlink() or not archives.is_dir():
        raise HarnessError("source archive directory must be a real directory")
    if output.is_symlink() or output.exists():
        raise HarnessError("refusing existing output")
    archive_root = archives.resolve(strict=True)
    spelling = output.expanduser().absolute()
    destination = spelling.parent.resolve(strict=True) / spelling.name
    if _within(destination, LIVE_ROOT.resolve()):
        raise HarnessError("refusing live runtime destination")
    if _within(destination, archive_root) or _within(archive_root, destination):
        raise HarnessError("output and archives must not be nested")
    return archive_root, spelling


def _archive(lock: dict[str, Any], root: Path) -> Path:
    path = _regular(root / lock["source"]["archiveFilename"], "SDL2 archive")
    if not _within(path, root) or sha256_file(path) != lock["source"]["sha256"]:
        raise HarnessError("SDL2 archive checksum does not match lock")
    return path


def _extract(lock: dict[str, Any], archive: Path, destination: Path) -> Path:
    """Extract, skipping only the locked Android-project symlinks."""
    destination.mkdir(parents=True)
    destination = destination.resolve(strict=True)
    ignored = lock["source"]["ignoredArchiveSymlinkPrefix"]
    with tarfile.open(archive, "r:gz") as tar:
        members = []
        for member in tar.getmembers():
            target = (destination / member.name).resolve()
            if member.name.startswith("/") or not _within(target, destination) or member.isdev() or member.islnk():
                raise HarnessError("unsafe SDL2 archive member")
            if member.issym():
                if not member.name.startswith(ignored):
                    raise HarnessError(f"unexpected SDL2 archive symlink: {member.name}")
                continue
            members.append(member)
        tar.extractall(destination, members=members, filter="data")
    source = destination / lock["source"]["sourceDirectory"]
    if source.is_symlink() or not source.is_dir():
        raise HarnessError("SDL2 archive source directory missing")
    return source


def _assert_contract(path: Path, source: dict[str, Any], rewritten: bool, sdk: str) -> dict[str, Any]:
    metadata = _metadata(path, sdk)
    phase = "postRewrite" if rewritten else "preRewrite"
    if _RECORD_LOCK:
        source[phase + "Dependencies"] = metadata["dependencies"]
    if metadata["installName"] != source[phase + "InstallName"] or metadata["dependencies"] != source[phase + "Dependencies"]:
        raise HarnessError(f"{path.name} {phase} contract differs")
    return metadata


def _build(lock: dict[str, Any], source_dir: Path, root: Path, toolchain: dict[str, Any], jobs: int) -> dict[str, Any]:
    install = root / "install"
    install.mkdir(parents=True)
    env = _child_environment({"PATH": "/usr/bin:/bin", "HOME": str(Path.home()), **lock["build"]["environment"]})
    common = [a.replace("$BUILD_ROOT", str(root)) for a in COMMON] + [
        f"-DCMAKE_INSTALL_PREFIX={install}", f"-DCMAKE_OSX_SYSROOT={toolchain['sdk']['path']}"]
    cmake, build = toolchain["cmake"]["path"], root / "sdl2-build"
    _run([cmake, "-S", str(source_dir), "-B", str(build), *common, *SDL2], env)
    _run([cmake, "--build", str(build), "--parallel", str(jobs)], env)
    _run([cmake, "--install", str(build)], env)
    source = lock["source"]
    artifact = _regular(install / "lib" / source["artifactFilename"], "built SDL2")
    linker = _assert_contract(artifact, source, False, lock["sdkVersion"])
    normalized = _normalize_reproducible_uuid(artifact)
    metadata = _assert_contract(artifact, source, False, lock["sdkVersion"])
    if _RECORD_LOCK:
        source["normalizedBuildSha256"] = metadata["sha256"]
        source["normalizedUUID"] = normalized["normalizedUUID"]
    elif metadata["sha256"] != source["normalizedBuildSha256"] or normalized["normalizedUUID"] != source["normalizedUUID"]:
        raise HarnessError("SDL2 normalized artifact differs from lock")
    return {"path": artifact, "metadata": metadata, "linkerOutput": linker, "install": install, "source": source_dir}


def _publish(lock: dict[str, Any], first: dict[str, Any], second: dict[str, Any], output: Path, toolchain: dict[str, Any]) -> None:
    if first["path"].read_bytes() != second["path"].read_bytes():
        raise HarnessError("independent SDL2 builds are not byte-identical")
    headers = [_tree_manifest(build["install"] / "include") for build in (first, second)]
    if headers[0] != headers[1]:
        raise HarnessError("independent SDL2 header trees differ")
    source = lock["source"]
    license_path = _regular(first["source"] / source["license"]["sourceRelativePath"], "SDL2 licence")
    if _RECORD_LOCK:
        source["license"]["sha256"] = sha256_file(license_path)
    elif sha256_file(license_path) != source["license"]["sha256"]:
        raise HarnessError("SDL2 licence text differs from lock")
    stage = Path(tempfile.mkdtemp(prefix=f".{output.name}.tmp-", dir=output.parent))
    try:
        prefix, runtime, licenses = stage / "prefix", stage / "runtime", stage / "licenses"
        # Headers + pkg-config only: the build prefix exists for Wine's configure.
        (prefix / "lib/pkgconfig").mkdir(parents=True)
        shutil.copytree(first["install"] / "include", prefix / "include")
        shutil.copy2(first["path"], prefix / "lib" / source["artifactFilename"])
        os.symlink(source["artifactFilename"], prefix / "lib/libSDL2.dylib")
        pc = (first["install"] / "lib/pkgconfig/sdl2.pc").read_text()
        (prefix / "lib/pkgconfig/sdl2.pc").write_text(pc.replace(str(first["install"]), str(output / "prefix")))
        runtime.mkdir()
        destination = runtime / source["destinationFilename"]
        shutil.copy2(first["path"], destination)
        _run(["/usr/bin/install_name_tool", "-id", source["postRewriteInstallName"], str(destination)])
        signature = _ad_hoc_sign(destination)
        post = _assert_contract(destination, source, True, lock["sdkVersion"])
        if _RECORD_LOCK:
            source["runtimeSha256"] = post["sha256"]
        elif post["sha256"] != source["runtimeSha256"]:
            raise HarnessError("SDL2 runtime rewrite differs from lock")
        licenses.mkdir()
        shutil.copy2(license_path, licenses / "LICENSE.txt")
        if _RECORD_LOCK:
            (stage / EMBEDDED_LOCK).write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")
        else:
            shutil.copy2(DEFAULT_LOCK, stage / EMBEDDED_LOCK)
        for path in [prefix / "include", *(prefix / "include").rglob("*")]:
            path.chmod(0o555 if path.is_dir() else 0o444)
        published_headers = _tree_manifest(prefix / "include", reject_links=True)
        transformation = {"preRewrite": first["metadata"], "postRewrite": post, "signature": signature}
        evidence = {
            "schemaVersion": 1, "kind": EVIDENCE_KIND, "stage": "build-input", "deployable": False,
            "lock": {"relativePath": EMBEDDED_LOCK, "sha256": sha256_file(stage / EMBEDDED_LOCK)},
            "source": {k: source[k] for k in ("version", "url", "archiveFilename", "sha256")},
            "license": source["license"], "toolchain": toolchain, "buildContract": lock["build"],
            "builds": [first["metadata"], second["metadata"]],
            "headerManifest": published_headers, "runtimeTransformation": transformation,
            "runtimeTransformationSha256": _canonical(transformation),
        }
        (stage / EVIDENCE).write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
        for path in stage.rglob("*"):
            if not path.is_symlink():
                path.chmod(0o555 if path.is_dir() else 0o444)
        stage.chmod(0o555)
        if output.exists() or output.is_symlink():
            raise HarnessError("output appeared during publication")
        os.rename(stage, output)
    except Exception:
        for path in [stage, *stage.rglob("*")]:
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o755)
        shutil.rmtree(stage, ignore_errors=True)
        raise


def _expected_pre(lock: dict[str, Any]) -> dict[str, Any]:
    source = lock["source"]
    return {"architecture": "arm64", "minimumMacOS": "14.0.0", "sdkMacOS": lock["sdkVersion"] + ".0",
            "installName": source["preRewriteInstallName"], "dependencies": source["preRewriteDependencies"],
            "sha256": source["normalizedBuildSha256"]}


def _expected_post(lock: dict[str, Any]) -> dict[str, Any]:
    source = lock["source"]
    return {"architecture": "arm64", "minimumMacOS": "14.0.0", "sdkMacOS": lock["sdkVersion"] + ".0",
            "installName": source["postRewriteInstallName"], "dependencies": source["postRewriteDependencies"],
            "sha256": source["runtimeSha256"]}


def _check_evidence(evidence: dict[str, Any], lock: dict[str, Any], embedded: Path) -> None:
    required = {"schemaVersion", "kind", "stage", "deployable", "lock", "source", "license", "toolchain",
                "buildContract", "builds", "headerManifest", "runtimeTransformation", "runtimeTransformationSha256"}
    identity = {"schemaVersion": 1, "kind": EVIDENCE_KIND, "stage": "build-input", "deployable": False}
    if set(evidence) != required or any(evidence.get(k) != v for k, v in identity.items()):
        raise HarnessError("evidence schema differs")
    source = lock["source"]
    if (evidence["lock"] != {"relativePath": EMBEDDED_LOCK, "sha256": sha256_file(embedded)}
            or evidence["source"] != {k: source[k] for k in ("version", "url", "archiveFilename", "sha256")}
            or evidence["license"] != source["license"] or evidence["buildContract"] != lock["build"]):
        raise HarnessError("evidence binding differs")
    if evidence["builds"] != [_expected_pre(lock), _expected_pre(lock)]:
        raise HarnessError("build evidence differs")
    transformation = evidence["runtimeTransformation"]
    if (evidence["runtimeTransformationSha256"] != _canonical(transformation)
            or set(transformation) != {"preRewrite", "postRewrite", "signature"}
            or transformation["preRewrite"] != _expected_pre(lock)
            or transformation["postRewrite"] != _expected_post(lock)
            or transformation["signature"].get("kind") != "adhoc"
            or transformation["signature"].get("timestamp") is not False):
        raise HarnessError("runtime transformation evidence differs")


def _check_runtime_dylib(path: Path, lock: dict[str, Any], evidence: dict[str, Any]) -> None:
    post = _assert_contract(path, lock["source"], True, lock["sdkVersion"])
    if post["sha256"] != lock["source"]["runtimeSha256"]:
        raise HarnessError("SDL2 runtime dylib differs from lock")
    _run(["/usr/bin/codesign", "--verify", "--strict", str(path)])
    if evidence["runtimeTransformation"]["signature"] != _signature(path):
        raise HarnessError("SDL2 runtime signature differs from evidence")


def validate_output(output: Path, repository_lock: Path = DEFAULT_LOCK) -> list[str]:
    try:
        if output.is_symlink():
            raise HarnessError("output must not be a symlink")
        root = output.resolve(strict=True)
        if not root.is_dir() or _within(root, LIVE_ROOT.resolve()):
            raise HarnessError("output is not a directory")
        if {p.name for p in root.iterdir()} != {"prefix", "runtime", "licenses", EMBEDDED_LOCK, EVIDENCE}:
            raise HarnessError("output contains unexpected top-level entries")
        lock = _load_lock(repository_lock)
        embedded = _regular(root / EMBEDDED_LOCK, "embedded lock")
        if sha256_file(embedded) != sha256_file(DEFAULT_LOCK):
            raise HarnessError("embedded lock differs")
        evidence = json.loads(_regular(root / EVIDENCE, "evidence").read_text())
        _check_evidence(evidence, lock, embedded)
        if evidence["toolchain"] != _toolchain(lock):
            raise HarnessError("toolchain evidence differs")
        source = lock["source"]
        if {p.name for p in (root / "runtime").iterdir()} != {source["destinationFilename"]}:
            raise HarnessError("runtime contains unexpected files")
        _check_runtime_dylib(root / "runtime" / source["destinationFilename"], lock, evidence)
        if sha256_file(_regular(root / "licenses/LICENSE.txt", "licence")) != source["license"]["sha256"]:
            raise HarnessError("licence text differs")
        if _metadata(root / "prefix/lib" / source["artifactFilename"], lock["sdkVersion"])["sha256"] != source["normalizedBuildSha256"]:
            raise HarnessError("prefix dylib differs")
        if evidence["headerManifest"] != _tree_manifest(root / "prefix/include", reject_links=True):
            raise HarnessError("header manifest differs")
        if str(output.expanduser().absolute() / "prefix") not in (root / "prefix/lib/pkgconfig/sdl2.pc").read_text():
            raise HarnessError("sdl2.pc does not point at the published prefix")
        for path in [root, *root.rglob("*")]:
            if path.is_symlink():
                continue
            if path.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
                raise HarnessError("published output is writable")
    except (HarnessError, OSError, json.JSONDecodeError, KeyError) as exc:
        return [str(exc)]
    return []


def validate_wine_runtime(wine_install: Path, repository_lock: Path = DEFAULT_LOCK) -> list[str]:
    try:
        root = _safe_product_root(wine_install)
        lock = _load_lock(repository_lock)
        source = lock["source"]
        runtime = _product_path(root, WINE_RUNTIME_RELATIVE, "runtime directory")
        provenance = _product_path(root, WINE_PROVENANCE_RELATIVE, "provenance directory")
        licenses = _product_path(root, WINE_LICENSE_RELATIVE, "licence directory")
        if {p.name for p in provenance.iterdir()} != {EMBEDDED_LOCK, EVIDENCE}:
            raise HarnessError("installed provenance contains unexpected entries")
        embedded = _regular(provenance / EMBEDDED_LOCK, "installed lock")
        if sha256_file(embedded) != sha256_file(_regular(DEFAULT_LOCK, "repository lock")):
            raise HarnessError("installed SDL2 lock differs from reviewed lock")
        evidence = json.loads(_regular(provenance / EVIDENCE, "installed evidence").read_text())
        _check_evidence(evidence, lock, embedded)
        dylib = _regular(runtime / source["destinationFilename"], "installed SDL2")
        if stat.S_IMODE(dylib.lstat().st_mode) != 0o444:
            raise HarnessError("installed SDL2 mode differs")
        _check_runtime_dylib(dylib, lock, evidence)
        if sha256_file(_regular(licenses / "LICENSE.txt", "installed licence")) != source["license"]["sha256"]:
            raise HarnessError("installed SDL2 licence differs")
        consumer = _regular(runtime / CONSUMER, "winebus.so")
        if source["destinationFilename"].encode() + b"\0" not in consumer.read_bytes():
            raise HarnessError("winebus.so does not dlopen the shipped SDL2 soname")
        for path in [provenance, licenses, *provenance.rglob("*"), *licenses.rglob("*")]:
            if path.is_symlink() or path.lstat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
                raise HarnessError("installed SDL2 provenance is writable or linked")
    except (HarnessError, OSError, json.JSONDecodeError, KeyError) as exc:
        return [str(exc)]
    return []


def install_wine_runtime(materialized: Path, wine_install: Path, repository_lock: Path = DEFAULT_LOCK) -> None:
    errors = validate_output(materialized, repository_lock)
    if errors:
        raise HarnessError("sealed SDL2 materialization is invalid: " + "; ".join(errors))
    root = _safe_product_root(wine_install)
    lock = _load_lock(repository_lock)
    runtime = _product_path(root, WINE_RUNTIME_RELATIVE, "runtime directory")
    provenance = _product_path(root, WINE_PROVENANCE_RELATIVE, "provenance directory")
    licenses = _product_path(root, WINE_LICENSE_RELATIVE, "licence directory")
    if runtime.is_symlink() or not runtime.is_dir():
        raise HarnessError("Wine install lacks a safe ARM64 Unix library directory")
    destination = runtime / lock["source"]["destinationFilename"]
    if any(p.exists() or p.is_symlink() for p in (destination, provenance, licenses)):
        raise HarnessError("Wine install already contains SDL2")
    source = materialized.resolve(strict=True)
    try:
        shutil.copyfile(source / "runtime" / destination.name, destination)
        destination.chmod(0o444)
        for directory, files in ((provenance, (EMBEDDED_LOCK, EVIDENCE)), (licenses, ("LICENSE.txt",))):
            directory.mkdir(parents=True, mode=0o755)
            for name in files:
                origin = source / ("licenses" if directory is licenses else "") / name
                shutil.copyfile(origin, directory / name)
                (directory / name).chmod(0o444)
            directory.chmod(0o555)
        errors = validate_wine_runtime(root, repository_lock)
        if errors:
            raise HarnessError("installed SDL2 validation failed: " + "; ".join(errors))
    except Exception:
        if destination.exists():
            destination.unlink()
        for directory in (provenance, licenses):
            if directory.exists() and not directory.is_symlink():
                directory.chmod(0o755)
                shutil.rmtree(directory, ignore_errors=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--source-archive-directory", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    parser.add_argument("--validate", action="store_true")
    parser.add_argument("--emit-lock", type=Path)
    parser.add_argument("--install-wine-runtime", type=Path)
    parser.add_argument("--validate-wine-runtime", type=Path)
    args = parser.parse_args()
    if sum(bool(v) for v in (args.validate, args.install_wine_runtime, args.validate_wine_runtime)) > 1:
        parser.error("--validate, --install-wine-runtime and --validate-wine-runtime are mutually exclusive")
    if args.install_wine_runtime:
        if args.output is None or args.source_archive_directory is not None:
            parser.error("--install-wine-runtime requires --output and cannot build")
        install_wine_runtime(args.output, args.install_wine_runtime, args.lock)
        return 0
    if args.validate_wine_runtime:
        errors = validate_wine_runtime(args.validate_wine_runtime, args.lock)
        print(json.dumps({"valid": not errors, "errors": errors}))
        return 0 if not errors else 1
    if args.validate:
        if args.output is None:
            parser.error("--validate requires --output")
        errors = validate_output(args.output, args.lock)
        print(json.dumps({"valid": not errors, "errors": errors}))
        return 0 if not errors else 1
    if args.output is None or args.source_archive_directory is None or args.jobs < 1:
        parser.error("--source-archive-directory, --output and positive --jobs are required")
    global _RECORD_LOCK
    _RECORD_LOCK = args.emit_lock is not None
    lock = json.loads(args.lock.read_text()) if _RECORD_LOCK else _load_lock(args.lock)
    archive_root, output = _paths(args.source_archive_directory, args.output)
    archive, toolchain = _archive(lock, archive_root), _toolchain(lock)
    # Fixed (not random) work directory so both builds see stable paths.
    work = output.parent / f"protonmac-sdl2-{output.name}.work"
    if work.exists() or work.is_symlink():
        raise HarnessError(f"stale SDL2 work directory: {work}")
    work.mkdir()
    try:
        first = _build(lock, _extract(lock, archive, work / "sources-one"), work / "build-one", toolchain, args.jobs)
        second = _build(lock, _extract(lock, archive, work / "sources-two"), work / "build-two", toolchain, args.jobs)
        _publish(lock, first, second, output, toolchain)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if _RECORD_LOCK:
        args.emit_lock.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")
        print(json.dumps({"emittedLock": str(args.emit_lock)}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except HarnessError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)
