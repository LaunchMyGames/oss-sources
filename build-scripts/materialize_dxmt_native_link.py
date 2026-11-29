#!/usr/bin/env python3
"""Offline inputs that keep DXMT's ``winemetal.so`` free of host libraries.

Homebrew's ``llvm@15`` is built with zstd, so ``libLLVMSupport.a`` (linked
statically into ``winemetal.so`` through DXMT's airconv) needs ``ZSTD_*``.
Before this, ``build.sh`` satisfied that with ``-L$(brew --prefix zstd)/lib
-lzstd`` and the SDK's re-exported ``libunwind`` resolved to
``llvm@15/lib/libunwind.1.dylib``: two absolute Homebrew load commands.

This tool builds a hidden-visibility static ``libzstd.a`` from the
checksum-locked release tarball (the archive is the only input; there is no
downloader) and reports the SDK ``libunwind.tbd`` stub to link explicitly, so
``winemetal.so`` loads only ``/usr/lib/system/libunwind.dylib`` and embeds
zstd.  Output::

    <output>/lib/libzstd.a
    <output>/licenses/zstd/LICENSE
    <output>/DXMTNativeLinkEvidence.json

``--print-link-arguments`` prints the two native link arguments build.sh
appends after the locked reproducibility flags.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from _harness import HarnessError, sha256_file  # noqa: E402

ROOT = SCRIPT_DIR.parents[1]
DEFAULT_LOCK = ROOT / "Config/arm64ec-fex/ProtonMacDXMTNativeLink.lock.json"
EVIDENCE = "DXMTNativeLinkEvidence.json"
STATIC_LIBRARY = Path("lib/libzstd.a")
UNWIND_INSTALL_NAME = "/usr/lib/system/libunwind.dylib"


def validate_lock(lock: Any) -> list[str]:
    identity = {
        "schemaVersion": 1,
        "kind": "protonmac-dxmt-native-link-lock",
        "stage": "build-input",
        "deployable": False,
        "architecture": "arm64",
        "minimumMacOS": "14.0",
    }
    if not isinstance(lock, dict) or set(lock) != {*identity, "sdkVersion", "zstd", "unwind"} \
            or any(lock.get(k) != v for k, v in identity.items()):
        return ["top-level contract is invalid"]
    errors = []
    zstd = lock["zstd"]
    if not isinstance(zstd, dict) or not isinstance(zstd.get("build"), dict) or \
            not isinstance(zstd.get("sha256"), str) or len(zstd["sha256"]) != 64 or \
            not zstd.get("licenses") or not zstd.get("requiredSymbols"):
        errors.append("zstd contract is invalid")
    else:
        flags = zstd["build"].get("cflags", [])
        if "-fvisibility=hidden" not in flags or "-DZSTDLIB_VISIBLE=" not in flags:
            errors.append("zstd must be built with hidden visibility (winemetal must not export it)")
    unwind = lock["unwind"]
    if not isinstance(unwind, dict) or unwind.get("installName") != UNWIND_INSTALL_NAME \
            or unwind.get("sdkStub") != "usr/lib/system/libunwind.tbd":
        errors.append("unwind must bind to the OS libunwind")
    return errors


def _load_lock(path: Path) -> dict[str, Any]:
    if sha256_file(path) != sha256_file(DEFAULT_LOCK):
        raise HarnessError("selected lock differs from repository lock")
    lock = json.loads(path.read_text(encoding="utf-8"))
    errors = validate_lock(lock)
    if errors:
        raise HarnessError("invalid DXMT native link lock: " + "; ".join(errors))
    return lock


def _run(args: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, check=False)
    if result.returncode:
        raise HarnessError(f"{Path(args[0]).name} failed: {(result.stderr or result.stdout)[-2000:]}")
    return result.stdout


def _sdk(lock: dict[str, Any]) -> Path:
    version = _run(["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-version"]).strip()
    path = Path(_run(["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path"]).strip())
    if version != lock["sdkVersion"] or not path.is_dir():
        raise HarnessError(f"locked macOS SDK {lock['sdkVersion']} is unavailable (found {version})")
    return path.resolve()


def unwind_stub(lock: dict[str, Any]) -> Path:
    stub = _sdk(lock) / lock["unwind"]["sdkStub"]
    text = stub.read_text(encoding="utf-8", errors="replace") if stub.is_file() else ""
    if UNWIND_INSTALL_NAME not in text:
        raise HarnessError(f"SDK stub {stub} does not describe {UNWIND_INSTALL_NAME}")
    return stub


def build(lock: dict[str, Any], archives: Path, output: Path) -> dict[str, Any]:
    zstd = lock["zstd"]
    archive = archives / zstd["archiveFilename"]
    if archive.is_symlink() or not archive.is_file() or sha256_file(archive) != zstd["sha256"]:
        raise HarnessError("zstd offline input checksum does not match lock")
    if output.exists() or output.is_symlink():
        raise HarnessError("refusing existing output")
    sdk = _sdk(lock)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="protonmac-dxmt-zstd-", dir=output.parent) as temp:
        work = Path(temp)
        with tarfile.open(archive, "r:gz") as tar:
            tar.extractall(work, filter="data")
        source = work / zstd["sourceDirectory"]
        env = {"PATH": "/usr/bin:/bin", "ZERO_AR_DATE": "1", "SOURCE_DATE_EPOCH": "0",
               "MACOSX_DEPLOYMENT_TARGET": "14.0"}
        if "DEVELOPER_DIR" in os.environ:
            env["DEVELOPER_DIR"] = os.environ["DEVELOPER_DIR"]
        if "SDKROOT" in os.environ:  # see materialize_wine_build_dependencies._child_environment
            env["SDKROOT"] = os.environ["SDKROOT"]
        objects = []
        units = sorted(p for d in zstd["build"]["sourceDirectories"] for p in (source / d).glob("*.c"))
        for index, unit in enumerate(units):
            obj = work / "obj" / f"{index:03d}-{unit.stem}.o"
            obj.parent.mkdir(exist_ok=True)
            _run(["/usr/bin/clang", "-isysroot", str(sdk), *zstd["build"]["cflags"],
                  f"-ffile-prefix-map={work}=/protonmac/zstd-build",
                  f"-ffile-prefix-map={work.resolve()}=/protonmac/zstd-build",
                  "-I", str(source / "lib"), "-I", str(source / "lib/common"),
                  "-c", str(unit), "-o", str(obj)], env=env)
            objects.append(obj)
        stage = work / "stage"
        (stage / STATIC_LIBRARY).parent.mkdir(parents=True)
        _run(["/usr/bin/libtool", "-static", "-D", "-no_warning_for_no_symbols",
              "-o", str(stage / STATIC_LIBRARY), *map(str, objects)], env=env)
        symbols = _run(["/usr/bin/nm", "-g", "-U", "-j", str(stage / STATIC_LIBRARY)]).split()
        missing = sorted(set(zstd["requiredSymbols"]) - set(symbols))
        if missing:
            raise HarnessError(f"libzstd.a lacks {missing}")
        if str(work).encode() in (stage / STATIC_LIBRARY).read_bytes():
            raise HarnessError("libzstd.a retains the build path")
        for entry in zstd["licenses"]:
            license_source = source / entry["path"]
            if sha256_file(license_source) != entry["sha256"]:
                raise HarnessError(f"zstd licence {entry['path']} differs from lock")
            target = stage / "licenses/zstd" / entry["path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(license_source, target)
        static_sha = sha256_file(stage / STATIC_LIBRARY)
        evidence = {
            "schemaVersion": 1,
            "kind": "protonmac-dxmt-native-link-evidence",
            "lockSha256": sha256_file(DEFAULT_LOCK),
            "zstd": {"version": zstd["version"], "archiveSha256": zstd["sha256"],
                     "staticLibrary": str(STATIC_LIBRARY), "staticLibrarySha256": static_sha,
                     "sdkVersion": lock["sdkVersion"]},
            "unwind": {"installName": UNWIND_INSTALL_NAME, "sdkStub": str(unwind_stub(lock))},
        }
        (stage / EVIDENCE).write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n",
                                      encoding="utf-8")
        os.rename(stage, output)
    locked = zstd.get("staticLibrarySha256")
    if locked and locked != static_sha:
        raise HarnessError(f"libzstd.a {static_sha} differs from the locked {locked}")
    return evidence


def validate(lock: dict[str, Any], output: Path) -> list[str]:
    try:
        evidence = json.loads((output / EVIDENCE).read_text(encoding="utf-8"))
        library = output / STATIC_LIBRARY
        if evidence.get("lockSha256") != sha256_file(DEFAULT_LOCK):
            raise HarnessError("evidence is bound to another lock")
        if sha256_file(library) != evidence["zstd"]["staticLibrarySha256"]:
            raise HarnessError("libzstd.a differs from its evidence")
        locked = lock["zstd"].get("staticLibrarySha256")
        if locked and sha256_file(library) != locked:
            raise HarnessError("libzstd.a differs from the lock")
        for entry in lock["zstd"]["licenses"]:
            if sha256_file(output / "licenses/zstd" / entry["path"]) != entry["sha256"]:
                raise HarnessError("zstd licence differs from lock")
    except (HarnessError, OSError, KeyError, json.JSONDecodeError) as exc:
        return [str(exc)]
    return []


def link_arguments(lock: dict[str, Any], output: Path | None) -> list[str]:
    arguments = [str(unwind_stub(lock))]
    if output is not None:
        arguments.append(str((output / STATIC_LIBRARY).resolve()))
    return arguments


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    parser.add_argument("--source-archive-directory", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--validate", action="store_true")
    parser.add_argument("--print-link-arguments", action="store_true",
                        help="print the native link suffix (unwind stub, then libzstd.a if --output)")
    args = parser.parse_args()
    lock = _load_lock(args.lock)
    if args.print_link_arguments:
        if args.output is not None:
            errors = validate(lock, args.output)
            if errors:
                raise HarnessError("; ".join(errors))
        print(" ".join(link_arguments(lock, args.output)))
        return 0
    if args.validate:
        if not args.output:
            parser.error("--validate requires --output")
        errors = validate(lock, args.output)
        print(json.dumps({"valid": not errors, "errors": errors}))
        return 0 if not errors else 1
    if not args.output or not args.source_archive_directory:
        parser.error("--source-archive-directory and --output are required")
    print(json.dumps(build(lock, args.source_archive_directory, args.output.absolute()), indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except HarnessError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)
