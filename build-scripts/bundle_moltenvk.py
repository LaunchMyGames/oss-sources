#!/usr/bin/env python3
"""Offline, hash-locked MoltenVK for the runtime's Vulkan support.

Wine 11.11 loads the host Vulkan driver in ``win32u.so``
(``dlopen(SONAME_LIBVULKAN)``) and only defines ``SONAME_LIBVULKAN`` when
configure can link ``libvulkan`` or ``libMoltenVK``.  On macOS the probe
records the leaf name ``libMoltenVK.dylib``, so at run time dyld resolves it
through ``DYLD_LIBRARY_PATH``/``DYLD_FALLBACK_LIBRARY_PATH``.  Every
ProtonMac launch (Steam, the worker, Wine helpers) puts the runtime's
``lib/wine/aarch64-unix`` there, because it hosts the locked FreeType/GnuTLS
closure (NativeDependencyBundle.libraryDirectory); plain ``lib/wine`` is NOT
on the Steam launch path.  So the runtime ships::

    lib/wine/aarch64-unix/libMoltenVK.dylib  arm64 slice of the upstream release,
                                          ad-hoc re-signed (no absolute rpath,
                                          system frameworks only)
    share/licenses/protonmac-moltenvk/    MoltenVK + statically linked licences
    share/protonmac/moltenvk/             embedded lock + evidence

No Khronos loader is involved: winevulkan talks to MoltenVK directly, so ICD
manifests and ``VK_ICD_FILENAMES`` play no part on this runtime.

Inputs are the upstream release tarball ``MoltenVK-macos.tar`` and the
licence texts of the components MoltenVK links statically (SPIRV-Cross,
SPIRV-Tools, cereal, SPIRV-Headers, Vulkan-Headers), each pinned to the
revision MoltenVK's ``ExternalRevisions`` names for the release.  This tool
has no downloader; nothing is used until its lock digest matches.

Published output (``--output``)::

    prefix/lib/libMoltenVK.dylib   the product (configure links against it)
    prefix/include/                upstream headers (informational; Wine
                                   carries its own vulkan.h)
    licenses/                      the locked licence texts
    ProtonMacMoltenVK.lock.json    the embedded lock
    MoltenVKEvidence.json          digests and Mach-O facts

The product is deterministic: ``lipo -thin arm64`` copies the slice bytes and
an ad-hoc ``codesign`` without a timestamp depends only on content, so two
materializations give the same ``signedSha256``.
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
from pathlib import Path, PurePosixPath
from typing import Any, Callable

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from _harness import HarnessError, sha256_file  # noqa: E402

ROOT = SCRIPT_DIR.parents[1]
DEFAULT_LOCK = ROOT / "Config/arm64ec-fex/ProtonMacMoltenVK.lock.json"
EMBEDDED_LOCK = DEFAULT_LOCK.name
EVIDENCE = "MoltenVKEvidence.json"
LOCK_KIND = "protonmac-moltenvk-lock"
EVIDENCE_KIND = "protonmac-moltenvk-evidence"
PRODUCT_RELATIVE = PurePosixPath("prefix/lib/libMoltenVK.dylib")
INCLUDE_RELATIVE = PurePosixPath("prefix/include")
LICENSES_RELATIVE = PurePosixPath("licenses")
RECORD = "RECORD"
SHA256_HEX = frozenset("0123456789abcdef")


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= SHA256_HEX


def _safe_relative(value: Any, label: str) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\n" in value:
        raise HarnessError(f"{label} is not a relative path")
    relative = PurePosixPath(value)
    if relative.is_absolute() or ".." in relative.parts:
        raise HarnessError(f"{label} escapes its root: {value}")
    return relative


# ------------------------------------------------------------------ the lock
def validate_lock(lock: dict[str, Any], *, allow_record: bool = False) -> list[str]:
    errors: list[str] = []
    if lock.get("schemaVersion") != 1 or lock.get("kind") != LOCK_KIND:
        errors.append("not a protonmac-moltenvk-lock v1")
    if lock.get("deployable") is not False:
        errors.append("a build-input lock must be deployable: false")
    archive = lock.get("archive")
    if not isinstance(archive, dict):
        return errors + ["archive section missing"]
    for key in ("filename", "url", "dylibMember", "includeMember", "licenseMember"):
        if not isinstance(archive.get(key), str) or not archive[key]:
            errors.append(f"archive.{key} missing")
    if isinstance(archive.get("filename"), str) and "/" in archive["filename"]:
        errors.append("archive.filename must be a leaf name")
    if not str(archive.get("url", "")).startswith("https://github.com/KhronosGroup/MoltenVK/releases/download/"):
        errors.append("archive.url must be an upstream KhronosGroup/MoltenVK release asset")
    for key in ("sha256", "dylibMemberSha256", "licenseMemberSha256"):
        if not _is_sha256(archive.get(key)):
            errors.append(f"archive.{key} is not a sha256")
    if not isinstance(archive.get("size"), int) or archive["size"] <= 0:
        errors.append("archive.size must be a positive integer")
    product = lock.get("product")
    if not isinstance(product, dict):
        return errors + ["product section missing"]
    if product.get("architecture") != "arm64":
        errors.append("product.architecture must be arm64")
    if product.get("installName") != "@rpath/libMoltenVK.dylib":
        errors.append("product.installName must be @rpath/libMoltenVK.dylib")
    for key in ("thinnedSha256", "signedSha256"):
        value = product.get(key)
        if not (_is_sha256(value) or (allow_record and value == RECORD)):
            errors.append(f"product.{key} is not a sha256")
    deps = product.get("allowedDependencies")
    if not isinstance(deps, list) or not deps:
        errors.append("product.allowedDependencies missing")
    else:
        for dep in deps:
            if not isinstance(dep, str) or not (dep.startswith("/System/Library/") or dep.startswith("/usr/lib/")):
                errors.append(f"product.allowedDependencies may only name OS libraries: {dep!r}")
    runtime = lock.get("runtime")
    if not isinstance(runtime, dict):
        return errors + ["runtime section missing"]
    try:
        library = _safe_relative(runtime.get("libraryRelativePath"), "runtime.libraryRelativePath")
        if library.parent != PurePosixPath("lib/wine/aarch64-unix") or library.name != "libMoltenVK.dylib":
            errors.append("runtime.libraryRelativePath must be lib/wine/aarch64-unix/libMoltenVK.dylib (Wine dlopens the leaf name from the launch dyld path)")
        _safe_relative(runtime.get("licenseRelativePath"), "runtime.licenseRelativePath")
        _safe_relative(runtime.get("provenanceRelativePath"), "runtime.provenanceRelativePath")
    except HarnessError as error:
        errors.append(str(error))
    licenses = lock.get("licenses")
    if not isinstance(licenses, list) or not licenses:
        errors.append("licenses missing")
    else:
        names = set()
        for entry in licenses:
            if not isinstance(entry, dict):
                errors.append("licence entry is not an object")
                continue
            for key in ("component", "spdx", "file", "source"):
                if not isinstance(entry.get(key), str) or not entry[key]:
                    errors.append(f"licence {entry.get('component')!r}: {key} missing")
            if not _is_sha256(entry.get("sha256")):
                errors.append(f"licence {entry.get('component')!r}: sha256 missing")
            if entry.get("source") != "archive" and "/" in str(entry.get("file", "")):
                errors.append(f"licence {entry.get('component')!r}: external file must be a leaf name")
            names.add(entry.get("component"))
        if "MoltenVK" not in names:
            errors.append("the MoltenVK licence itself must be recorded")
    return errors


def load_lock(path: Path, *, allow_record: bool = False) -> dict[str, Any]:
    try:
        lock = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        raise HarnessError(f"cannot read MoltenVK lock {path}: {error}") from error
    errors = validate_lock(lock, allow_record=allow_record)
    if errors:
        raise HarnessError("invalid MoltenVK lock: " + "; ".join(errors))
    return lock


# ------------------------------------------------------------- Mach-O facts
def _run(argv: list[str]) -> str:
    result = subprocess.run(argv, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise HarnessError(f"{argv[0]} failed: {(result.stderr or result.stdout).strip()}")
    return result.stdout


def parse_otool_load(text: str) -> dict[str, Any]:
    """Facts from ``otool -l`` output: install name, dylibs, rpaths, minos."""
    facts: dict[str, Any] = {"installName": None, "dependencies": [], "rpaths": [], "minos": None}
    command = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("cmd "):
            command = line.split()[1]
        elif line.startswith("name ") and command in ("LC_ID_DYLIB", "LC_LOAD_DYLIB", "LC_LOAD_WEAK_DYLIB",
                                                      "LC_REEXPORT_DYLIB", "LC_LAZY_LOAD_DYLIB"):
            name = line[5:].split(" (offset")[0].strip()
            if command == "LC_ID_DYLIB":
                facts["installName"] = name
            else:
                facts["dependencies"].append(name)
        elif line.startswith("path ") and command == "LC_RPATH":
            facts["rpaths"].append(line[5:].split(" (offset")[0].strip())
        elif line.startswith("minos ") and command == "LC_BUILD_VERSION":
            facts["minos"] = line.split()[1]
    return facts


def check_macho_facts(facts: dict[str, Any], lock: dict[str, Any]) -> list[str]:
    product = lock["product"]
    errors = []
    if facts.get("installName") != product["installName"]:
        errors.append(f"install name {facts.get('installName')!r} != {product['installName']!r}")
    if facts.get("rpaths"):
        errors.append(f"product carries LC_RPATH entries: {facts['rpaths']}")
    allowed = set(product["allowedDependencies"])
    extra = sorted(set(facts.get("dependencies", [])) - allowed)
    if extra:
        errors.append(f"product links outside the OS allowlist: {extra}")
    if product.get("minimumMacOS") and facts.get("minos") != product["minimumMacOS"]:
        errors.append(f"minos {facts.get('minos')!r} != {product['minimumMacOS']!r}")
    return errors


def macho_facts(path: Path) -> dict[str, Any]:
    archs = _run(["/usr/bin/lipo", "-archs", str(path)]).split()
    facts = parse_otool_load(_run(["/usr/bin/otool", "-l", str(path)]))
    facts["architectures"] = archs
    return facts


def thin_and_sign(universal: Path, product: Path) -> str:
    """arm64 slice, ad-hoc signed without a timestamp. Returns the thinned digest."""
    _run(["/usr/bin/lipo", "-thin", "arm64", str(universal), "-output", str(product)])
    thinned = sha256_file(product)
    _run(["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", str(product)])
    _run(["/usr/bin/codesign", "--verify", "--strict", str(product)])
    return thinned


# ------------------------------------------------------------ materialize
def _verify_archive(lock: dict[str, Any], directory: Path) -> Path:
    archive = lock["archive"]
    path = directory / archive["filename"]
    if not path.is_file() or path.is_symlink():
        raise HarnessError(f"missing MoltenVK archive {path} (download {archive['url']})")
    if path.stat().st_size != archive["size"]:
        raise HarnessError(f"{path.name}: size {path.stat().st_size} != locked {archive['size']}")
    digest = sha256_file(path)
    if digest != archive["sha256"]:
        raise HarnessError(f"{path.name}: sha256 {digest} != locked {archive['sha256']}")
    return path


def _extract(archive_path: Path, lock: dict[str, Any], destination: Path) -> dict[str, Path]:
    """Extract only the dylib, the licence and the include tree, refusing unsafe members."""
    archive = lock["archive"]
    dylib = _safe_relative(archive["dylibMember"], "archive.dylibMember")
    licence = _safe_relative(archive["licenseMember"], "archive.licenseMember")
    include = _safe_relative(archive["includeMember"], "archive.includeMember")
    found: dict[str, Path] = {}
    with tarfile.open(archive_path) as tar:
        for member in tar.getmembers():
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts:
                raise HarnessError(f"unsafe archive member {member.name}")
            wanted = name in (dylib, licence) or include in name.parents
            if not wanted:
                continue
            if member.issym() or member.islnk():
                raise HarnessError(f"refusing link member {member.name}")
            if member.isdir():
                continue
            if not member.isfile():
                raise HarnessError(f"refusing special member {member.name}")
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            source = tar.extractfile(member)
            assert source is not None
            with source, target.open("wb") as handle:
                shutil.copyfileobj(source, handle)
            if name == dylib:
                found["dylib"] = target
            elif name == licence:
                found["license"] = target
            else:
                found.setdefault("include", destination / include)
    for key in ("dylib", "license", "include"):
        if key not in found:
            raise HarnessError(f"archive has no {key} member")
    if sha256_file(found["dylib"]) != archive["dylibMemberSha256"]:
        raise HarnessError("archive dylib member does not match dylibMemberSha256")
    if sha256_file(found["license"]) != archive["licenseMemberSha256"]:
        raise HarnessError("archive LICENSE member does not match licenseMemberSha256")
    return found


def _collect_licenses(lock: dict[str, Any], archive_license: Path, directory: Path, output: Path) -> list[dict[str, Any]]:
    out = output / LICENSES_RELATIVE
    out.mkdir(parents=True, exist_ok=True)
    records = []
    for entry in lock["licenses"]:
        source = archive_license if entry["source"] == "archive" else directory / entry["file"]
        if not source.is_file():
            raise HarnessError(f"missing licence text for {entry['component']}: {source}")
        digest = sha256_file(source)
        if digest != entry["sha256"]:
            raise HarnessError(f"licence {entry['component']}: sha256 {digest} != locked {entry['sha256']}")
        target = out / f"{entry['component']}.LICENSE"
        shutil.copyfile(source, target)
        target.chmod(0o444)
        records.append({"component": entry["component"], "spdx": entry["spdx"],
                        "path": (LICENSES_RELATIVE / target.name).as_posix(), "sha256": digest})
    return records


def materialize(lock_path: Path, archives: Path, output: Path, *, record: bool = False,
                thinner: Callable[[Path, Path], str] = thin_and_sign,
                inspector: Callable[[Path], dict[str, Any]] = macho_facts) -> dict[str, Any]:
    lock = load_lock(lock_path, allow_record=record)
    if output.exists():
        raise HarnessError(f"output already exists: {output}")
    archive_path = _verify_archive(lock, archives)
    output.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".moltenvk-", dir=output.parent))
    try:
        extracted = _extract(archive_path, lock, staging / "extract")
        product = staging / "out" / PRODUCT_RELATIVE
        product.parent.mkdir(parents=True)
        thinned = thinner(extracted["dylib"], product)
        signed = sha256_file(product)
        facts = inspector(product)
        errors = check_macho_facts(facts, lock)
        if facts.get("architectures") != ["arm64"]:
            errors.append(f"product architectures {facts.get('architectures')} != ['arm64']")
        observed = {"thinnedSha256": thinned, "signedSha256": signed}
        for key, value in observed.items():
            if lock["product"][key] == RECORD:
                lock["product"][key] = value
            elif lock["product"][key] != value:
                errors.append(f"product {key} {value} != locked {lock['product'][key]}")
        if errors:
            raise HarnessError("MoltenVK product rejected: " + "; ".join(errors))
        product.chmod(0o555)
        shutil.copytree(extracted["include"], staging / "out" / INCLUDE_RELATIVE)
        licenses = _collect_licenses(lock, extracted["license"], archives, staging / "out")
        evidence = {
            "schemaVersion": 1,
            "kind": EVIDENCE_KIND,
            "version": lock["version"],
            "archive": {"filename": lock["archive"]["filename"], "sha256": lock["archive"]["sha256"]},
            "product": {"path": PRODUCT_RELATIVE.as_posix(), "thinnedSha256": thinned, "signedSha256": signed,
                        "architectures": facts.get("architectures"), "installName": facts.get("installName"),
                        "dependencies": facts.get("dependencies"), "rpaths": facts.get("rpaths"),
                        "minos": facts.get("minos")},
            "licenses": licenses,
        }
        (staging / "out" / EMBEDDED_LOCK).write_text(json.dumps(lock, indent=2, sort_keys=False) + "\n")
        (staging / "out" / EVIDENCE).write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
        os.rename(staging / "out", output)
        return evidence
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def validate_output(output: Path, lock_path: Path = DEFAULT_LOCK,
                    inspector: Callable[[Path], dict[str, Any]] = macho_facts) -> list[str]:
    lock = load_lock(lock_path)
    errors = []
    try:
        embedded = json.loads((output / EMBEDDED_LOCK).read_text())
    except (OSError, ValueError) as error:
        return [f"embedded lock unreadable: {error}"]
    if embedded != lock:
        errors.append("embedded lock differs from the repository lock")
    product = output / PRODUCT_RELATIVE
    if not product.is_file():
        return errors + ["product missing"]
    if sha256_file(product) != lock["product"]["signedSha256"]:
        errors.append("product does not match signedSha256")
    errors += check_macho_facts(inspector(product), lock)
    for entry in lock["licenses"]:
        path = output / LICENSES_RELATIVE / f"{entry['component']}.LICENSE"
        if not path.is_file() or sha256_file(path) != entry["sha256"]:
            errors.append(f"licence {entry['component']} missing or altered")
    return errors


# ----------------------------------------------------------------- install
def install(output: Path, wine_root: Path, lock_path: Path = DEFAULT_LOCK,
            inspector: Callable[[Path], dict[str, Any]] = macho_facts) -> None:
    errors = validate_output(output, lock_path, inspector)
    if errors:
        raise HarnessError("refusing to install an invalid MoltenVK materialization: " + "; ".join(errors))
    lock = load_lock(lock_path)
    runtime = lock["runtime"]
    library = wine_root / runtime["libraryRelativePath"]
    library.parent.mkdir(parents=True, exist_ok=True)
    if library.exists():
        library.chmod(0o755)
        library.unlink()
    shutil.copyfile(output / PRODUCT_RELATIVE, library)
    library.chmod(0o755)
    licenses = wine_root / runtime["licenseRelativePath"]
    if licenses.exists():
        shutil.rmtree(licenses)
    shutil.copytree(output / LICENSES_RELATIVE, licenses)
    provenance = wine_root / runtime["provenanceRelativePath"]
    provenance.mkdir(parents=True, exist_ok=True)
    for name in (EMBEDDED_LOCK, EVIDENCE):
        target = provenance / name
        if target.exists():
            target.chmod(0o644)
        shutil.copyfile(output / name, target)


def validate_installed(wine_root: Path, lock_path: Path = DEFAULT_LOCK, *, require_consumer: bool = True,
                       inspector: Callable[[Path], dict[str, Any]] = macho_facts) -> list[str]:
    lock = load_lock(lock_path)
    runtime = lock["runtime"]
    errors = []
    library = wine_root / runtime["libraryRelativePath"]
    if not library.is_file() or library.is_symlink():
        return [f"{runtime['libraryRelativePath']} missing"]
    if sha256_file(library) != lock["product"]["signedSha256"]:
        errors.append("installed libMoltenVK.dylib does not match signedSha256")
    errors += check_macho_facts(inspector(library), lock)
    for entry in lock["licenses"]:
        path = wine_root / runtime["licenseRelativePath"] / f"{entry['component']}.LICENSE"
        if not path.is_file() or sha256_file(path) != entry["sha256"]:
            errors.append(f"installed licence {entry['component']} missing or altered")
    try:
        embedded = json.loads((wine_root / runtime["provenanceRelativePath"] / EMBEDDED_LOCK).read_text())
        if embedded != lock:
            errors.append("installed provenance lock differs from the repository lock")
    except (OSError, ValueError):
        errors.append("installed provenance lock unreadable")
    if require_consumer:
        # A bundled ICD nobody loads is dead weight: win32u.so must have been
        # configured with SONAME_LIBVULKAN = the leaf name we ship.
        win32u = wine_root / "lib/wine/aarch64-unix/win32u.so"
        leaf = PurePosixPath(runtime["libraryRelativePath"]).name.encode()
        if not win32u.is_file() or leaf + b"\0" not in win32u.read_bytes():
            errors.append("lib/wine/aarch64-unix/win32u.so does not dlopen libMoltenVK.dylib "
                          "(Wine configured without Vulkan)")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--archive-directory", type=Path, help="holds MoltenVK-macos.tar and LICENSE.* texts")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    parser.add_argument("--record", action="store_true",
                        help="accept RECORD placeholders and print the observed product digests")
    parser.add_argument("--validate", action="store_true")
    parser.add_argument("--install-wine-runtime", type=Path)
    parser.add_argument("--validate-wine-runtime", type=Path)
    parser.add_argument("--no-consumer-check", action="store_true",
                        help="with --validate-wine-runtime: do not require a Vulkan-configured win32u.so")
    args = parser.parse_args()
    try:
        if args.validate_wine_runtime:
            errors = validate_installed(args.validate_wine_runtime, args.lock,
                                        require_consumer=not args.no_consumer_check)
        elif args.install_wine_runtime:
            if not args.output:
                raise HarnessError("--install-wine-runtime needs --output")
            install(args.output, args.install_wine_runtime, args.lock)
            errors = []
        elif args.validate:
            if not args.output:
                raise HarnessError("--validate needs --output")
            errors = validate_output(args.output, args.lock)
        else:
            if not (args.archive_directory and args.output):
                raise HarnessError("materializing needs --archive-directory and --output")
            evidence = materialize(args.lock, args.archive_directory, args.output, record=args.record)
            print(json.dumps(evidence["product"], indent=2, sort_keys=True))
            errors = []
    except HarnessError as error:
        print(f"bundle_moltenvk: {error}", file=sys.stderr)
        return 1
    for error in errors:
        print(f"bundle_moltenvk: {error}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
