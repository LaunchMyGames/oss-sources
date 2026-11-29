#!/usr/bin/env python3
"""Offline, hash-locked Wine Mono for the runtime's shared data directory.

Wine's ``mscoree`` hosts .NET Framework executables on Wine Mono.  It looks for
``wine-mono-<WINE_MONO_VERSION>`` under ``%WINEDATADIR%\\mono`` first (after
the prefix-local ``C:\\windows\\mono`` and the ``HKCU\\Software\\Wine\\Mono``
override), and ntdll derives ``WINEDATADIR`` from its own location
(``lib/wine/..`` -> ``share/wine``).  Shipping the upstream binary tarball at::

    share/wine/mono/wine-mono-<version>/

therefore makes .NET work in every bottle without installing anything into a
prefix and without a network download.  ``wineboot`` still registers the small
``winemono-support.msi`` from that directory (registry keys, GAC shims), which
is how upstream Wine behaves with a shared install.

The binary tarball ships no licence texts, so they come from the matching
upstream source tarball (also hash-locked).  Both archives are inputs: this
tool has no downloader, and nothing is trusted until its lock digest matches.

Published output (``--output``)::

    mono/wine-mono-<version>/   the verified tree (files 0444, dirs 0555,
                                upstream's 155 in-tree relative symlinks kept)
    licenses/<component>/...    the locked licence texts
    ProtonMacWineMono.lock.json the embedded lock
    WineMonoEvidence.json       archive digests, tree identity, licences

By default the tree is trimmed of compile-time-only content (the lock's
``trim.directories``: ``lib/mono/<version>-api`` reference assemblies, the
``lib/mono/4.0`` links into them and ``xbuild-frameworks``), which the Mono
runtime never loads.  ``--no-trim`` ships upstream's complete tree; each
variant has its own locked tree identity.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from _harness import HarnessError, sha256_file  # noqa: E402

ROOT = SCRIPT_DIR.parents[1]
DEFAULT_LOCK = ROOT / "Config/arm64ec-fex/ProtonMacWineMono.lock.json"
EMBEDDED_LOCK = DEFAULT_LOCK.name
EVIDENCE = "WineMonoEvidence.json"
LOCK_KIND = "protonmac-wine-mono-lock"
EVIDENCE_KIND = "protonmac-wine-mono-evidence"
MONO_PARENT_RELATIVE = PurePosixPath("share/wine/mono")
PROVENANCE_RELATIVE = PurePosixPath("share/protonmac/wine-mono")
LICENSE_RELATIVE = PurePosixPath("share/licenses/protonmac-wine-mono")
LIVE_ROOT = Path.home() / "Library/Application Support/ProtonMac/Runtimes"
# The mscoree builds that must agree with the shipped version, and the DLL
# name each one resolves (ARM64EC half: x86_64; i386: x86).  The native arm64
# half of the ARM64X mscoree looks for bin/libmono-2.0.dll, which Wine Mono
# does not ship: native arm64 processes cannot host .NET on this runtime.
MSCOREE_CONSUMERS = ("lib/wine/aarch64-windows/mscoree.dll", "lib/wine/i386-windows/mscoree.dll")
KEY_FILES = (
    "bin/libmono-2.0-x86.dll",
    "bin/libmono-2.0-x86_64.dll",
    "lib/mono/4.5/mscorlib.dll",
    "etc/mono/config",
    "support/winemono-support.msi",
)
TRIM_DIRECTORY = re.compile(r"lib/mono/(\d+(\.\d+)*-api|4\.0|xbuild-frameworks)")
_RECORD_LOCK = False


# --------------------------------------------------------------------- helpers

def _within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return True


def _regular(path: Path, label: str) -> Path:
    if path.is_symlink() or not path.is_file():
        raise HarnessError(f"{label} must be a regular non-symlink file: {path}")
    return path.resolve(strict=True)


def _safe_root(path: Path, label: str, *, must_exist: bool = True) -> Path:
    spelling = path.expanduser().absolute()
    if spelling.is_symlink() or (must_exist and not spelling.is_dir()):
        raise HarnessError(f"{label} must be a real directory: {path}")
    current = Path(spelling.anchor)
    for part in spelling.parent.parts[1:]:
        current /= part
        if current.is_symlink() and current not in {Path("/tmp"), Path("/var")}:
            raise HarnessError(f"{label} parent must not contain a symlink: {current}")
    resolved = spelling.resolve(strict=must_exist)
    if _within(resolved, LIVE_ROOT.resolve()):
        raise HarnessError(f"refusing live runtime {label}")
    return resolved


def _product(root: Path, relative: PurePosixPath) -> Path:
    path = root.joinpath(*relative.parts)
    for i in range(0, len(relative.parts) + 1):
        ancestor = root.joinpath(*relative.parts[:i])
        if ancestor.is_symlink():
            raise HarnessError(f"destination contains a symlink: {ancestor}")
    if not _within(path.resolve(strict=False), root.resolve()):
        raise HarnessError("destination escapes the install root")
    return path


def install_relative(lock: dict[str, Any]) -> PurePosixPath:
    return MONO_PARENT_RELATIVE / f"wine-mono-{lock['version']}"


# ------------------------------------------------------------------------ lock

def validate_lock(lock: dict[str, Any], *, allow_unrecorded: bool = False) -> list[str]:
    errors: list[str] = []
    identity = {"schemaVersion": 1, "kind": LOCK_KIND, "stage": "build-input", "deployable": False}
    expected = {*identity, "version", "wineExpectation", "archives", "runtime", "tree",
                "untrimmedTree", "trim", "licenses"}
    if not isinstance(lock, dict) or set(lock) != expected or any(lock.get(k) != v for k, v in identity.items()):
        return ["top-level contract is invalid"]
    version = lock["version"]
    if not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", version):
        return ["version is invalid"]
    wine = lock["wineExpectation"]
    if not isinstance(wine, dict) or wine.get("WINE_MONO_VERSION") != version or \
            not re.fullmatch(r"[0-9a-f]{64}", str(wine.get("appwizMsiSha256", ""))):
        errors.append("wineExpectation must pin WINE_MONO_VERSION and the appwiz MSI digest")
    archives = lock["archives"]
    required = {"filename", "url", "mirrors", "sha256", "size", "topDirectory"}
    if not isinstance(archives, dict) or set(archives) != {"binary", "source"}:
        errors.append("archives must be exactly binary and source")
    else:
        for name, item in archives.items():
            if not isinstance(item, dict) or set(item) != required or \
                    not re.fullmatch(r"[0-9a-f]{64}", str(item.get("sha256", ""))) or \
                    not isinstance(item.get("size"), int) or \
                    item.get("topDirectory") != f"wine-mono-{version}" or \
                    not str(item.get("url", "")).startswith("https://") or \
                    "/" in item.get("filename", "/") or version not in item.get("filename", ""):
                errors.append(f"{name} archive contract is invalid")
    runtime = lock["runtime"]
    if runtime != {
        "installRelativePath": str(MONO_PARENT_RELATIVE / f"wine-mono-{version}"),
        "provenanceRelativePath": str(PROVENANCE_RELATIVE),
        "licenseRelativePath": str(LICENSE_RELATIVE),
        "keyFiles": list(KEY_FILES),
    }:
        errors.append("runtime contract is invalid")
    tree_keys = {"files", "symlinks", "directories", "bytes", "treeSha256", "keyFileSha256"}
    for name in ("tree", "untrimmedTree"):
        tree = lock[name]
        if not isinstance(tree, dict) or not (set(tree) <= tree_keys):
            errors.append(f"{name} contract is invalid")
        elif not allow_unrecorded and (
            set(tree) != tree_keys
            or not re.fullmatch(r"[0-9a-f]{64}", str(tree["treeSha256"]))
            or set(tree["keyFileSha256"]) != set(KEY_FILES)
        ):
            errors.append(f"{name} has no recorded identity")
    trim = lock["trim"]
    if not isinstance(trim, dict) or set(trim) != {"default", "reason", "directories"} or \
            trim["default"] is not True or not isinstance(trim["directories"], list) or \
            not trim["directories"] or trim["directories"] != sorted(set(trim["directories"])) or \
            not all(isinstance(d, str) and TRIM_DIRECTORY.fullmatch(d) for d in trim["directories"]) or \
            any(k.startswith(d + "/") for d in trim["directories"] for k in KEY_FILES):
        errors.append("trim contract is invalid")
    licenses = lock["licenses"]
    if not isinstance(licenses, list) or not licenses:
        errors.append("licenses must be a non-empty list")
    else:
        seen: set[str] = set()
        for entry in licenses:
            keys = {"component", "license", "source", "path", "sha256"}
            if not isinstance(entry, dict) or not ({"component", "license", "source", "path"} <= set(entry) <= keys):
                errors.append("licence entry is invalid")
                continue
            path = PurePosixPath(entry["path"])
            if path.is_absolute() or ".." in path.parts or entry["path"] in seen:
                errors.append(f"licence path is invalid: {entry['path']}")
            seen.add(entry["path"])
            if not allow_unrecorded and not re.fullmatch(r"[0-9a-f]{64}", str(entry.get("sha256", ""))):
                errors.append(f"licence {entry['path']} has no recorded digest")
    return errors


def _load_lock(path: Path, *, allow_unrecorded: bool = False) -> dict[str, Any]:
    selected = _regular(path, "lock")
    if sha256_file(selected) != sha256_file(_regular(DEFAULT_LOCK, "repository lock")):
        raise HarnessError("selected lock differs from repository lock")
    try:
        lock = json.loads(selected.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HarnessError(f"invalid lock: {exc}") from exc
    errors = validate_lock(lock, allow_unrecorded=allow_unrecorded)
    if errors:
        raise HarnessError("invalid lock: " + "; ".join(errors))
    return lock


# ------------------------------------------------------------------ tree identity

def tree_identity(root: Path) -> dict[str, Any]:
    """Canonical identity of a Wine Mono tree: every path, type, digest, link."""
    rows: list[str] = []
    files = symlinks = directories = total = 0
    key: dict[str, str] = {}
    resolved_root = root.resolve()
    for path in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
        relative = path.relative_to(root).as_posix()
        if "\n" in relative or "\t" in relative:
            raise HarnessError(f"unsupported character in Mono path: {relative!r}")
        if path.is_symlink():
            target = os.readlink(path)
            resolved = (path.parent / target).resolve()
            if os.path.isabs(target) or not _within(resolved, resolved_root) or not resolved.is_file():
                raise HarnessError(f"Mono symlink escapes or dangles: {relative} -> {target}")
            rows.append(f"l\t{relative}\t{target}")
            symlinks += 1
        elif path.is_dir():
            rows.append(f"d\t{relative}")
            directories += 1
        elif path.is_file():
            if path.lstat().st_nlink != 1:
                raise HarnessError(f"Mono file is hard-linked: {relative}")
            digest = sha256_file(path)
            size = path.lstat().st_size
            rows.append(f"f\t{relative}\t{digest}\t{size}")
            files += 1
            total += size
            if relative in KEY_FILES:
                key[relative] = digest
        else:
            raise HarnessError(f"Mono tree contains a special file: {relative}")
    return {
        "files": files,
        "symlinks": symlinks,
        "directories": directories,
        "bytes": total,
        "treeSha256": hashlib.sha256(("\n".join(rows) + "\n").encode()).hexdigest(),
        "keyFileSha256": dict(sorted(key.items())),
    }


def _seal(root: Path) -> None:
    for path in sorted([root, *root.rglob("*")], key=lambda p: len(p.parts), reverse=True):
        if path.is_symlink():
            continue
        path.chmod(0o555 if path.is_dir() else 0o444)


def _unseal(root: Path) -> None:
    if not root.exists():
        return
    for path in sorted([root, *root.rglob("*")], key=lambda p: len(p.parts)):
        if not path.is_symlink():
            path.chmod(0o755 if path.is_dir() else 0o644)


def _validate_sealed(root: Path) -> None:
    for path in [root, *root.rglob("*")]:
        if path.is_symlink():
            continue
        if path.lstat().st_mode & 0o222:
            raise HarnessError(f"published Wine Mono entry is writable: {path}")


# ------------------------------------------------------------------ materialize

def _archive(lock: dict[str, Any], directory: Path, name: str) -> Path:
    item = lock["archives"][name]
    path = _regular(directory / item["filename"], f"{name} archive")
    if path.stat().st_size != item["size"] or sha256_file(path) != item["sha256"]:
        raise HarnessError(f"{item['filename']} differs from lock")
    return path


def _member_relative(member: tarfile.TarInfo, top: str) -> PurePosixPath | None:
    name = PurePosixPath(member.name)
    if name.is_absolute() or ".." in name.parts or not name.parts or name.parts[0] != top:
        raise HarnessError(f"archive member escapes {top}: {member.name}")
    if len(name.parts) == 1:
        return None
    return PurePosixPath(*name.parts[1:])


def _extract_binary(archive: Path, top: str, destination: Path) -> None:
    destination.mkdir(parents=True)
    with tarfile.open(archive, "r:xz") as tar:
        for member in tar:
            relative = _member_relative(member, top)
            if relative is None:
                continue
            target = destination.joinpath(*relative.parts)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isreg():
                target.parent.mkdir(parents=True, exist_ok=True)
                source = tar.extractfile(member)
                assert source is not None
                with open(target, "xb") as out:
                    shutil.copyfileobj(source, out, 1 << 20)
            elif member.issym():
                link = PurePosixPath(member.linkname)
                if link.is_absolute():
                    raise HarnessError(f"absolute symlink in archive: {member.name}")
                target.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(member.linkname, target)
            else:
                raise HarnessError(f"unsupported archive member type: {member.name}")
    # tree_identity rejects escaping or dangling symlinks.


def _extract_licenses(archive: Path, top: str, licenses: list[dict[str, Any]], destination: Path) -> None:
    wanted = {entry["source"]: entry for entry in licenses}
    found: set[str] = set()
    destination.mkdir(parents=True)
    with tarfile.open(archive, "r:xz") as tar:
        for member in tar:
            if not member.name.startswith(top + "/"):
                continue
            relative = member.name[len(top) + 1:]
            if relative not in wanted:
                continue
            if not member.isreg():
                raise HarnessError(f"licence source is not a regular file: {relative}")
            entry = wanted[relative]
            target = destination.joinpath(*PurePosixPath(entry["path"]).parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            source = tar.extractfile(member)
            assert source is not None
            with open(target, "xb") as out:
                shutil.copyfileobj(source, out)
            found.add(relative)
            if found == set(wanted):
                break
    missing = sorted(set(wanted) - found)
    if missing:
        raise HarnessError("source archive lacks locked licence files: " + ", ".join(missing))


def _check_licenses(root: Path, lock: dict[str, Any]) -> None:
    expected = {entry["path"] for entry in lock["licenses"]}
    present = {p.relative_to(root).as_posix() for p in root.rglob("*") if not p.is_dir()}
    if present != expected:
        raise HarnessError("licence directory differs from the locked set")
    for entry in lock["licenses"]:
        path = _regular(root.joinpath(*PurePosixPath(entry["path"]).parts), "licence")
        digest = sha256_file(path)
        if _RECORD_LOCK:
            entry["sha256"] = digest
        elif digest != entry["sha256"]:
            raise HarnessError(f"licence {entry['path']} differs from lock")


def _tree_key(trimmed: bool) -> str:
    return "tree" if trimmed else "untrimmedTree"


def _check_tree(tree_root: Path, lock: dict[str, Any], trimmed: bool) -> dict[str, Any]:
    identity = tree_identity(tree_root)
    key = _tree_key(trimmed)
    if _RECORD_LOCK:
        lock[key] = identity
    elif identity != lock[key]:
        raise HarnessError(f"Wine Mono tree differs from lock ({key})")
    return identity


def _trim(tree_root: Path, lock: dict[str, Any]) -> None:
    """Remove the locked compile-time-only directories (exactly those)."""
    present = sorted(p.relative_to(tree_root).as_posix() for p in (tree_root / "lib/mono").iterdir()
                     if p.is_dir() and not p.is_symlink() and
                     TRIM_DIRECTORY.fullmatch(p.relative_to(tree_root).as_posix()))
    if present != lock["trim"]["directories"]:
        raise HarnessError(f"trim set differs from lock: {present}")
    for relative in present:
        shutil.rmtree(tree_root / relative)


def _evidence(lock: dict[str, Any], identity: dict[str, Any], trimmed: bool) -> dict[str, Any]:
    return {
        "trimmed": trimmed,
        "trimmedDirectories": lock["trim"]["directories"] if trimmed else [],
        "schemaVersion": 1,
        "kind": EVIDENCE_KIND,
        "version": lock["version"],
        "lock": {"name": EMBEDDED_LOCK, "sha256": None},
        "archives": {name: {k: item[k] for k in ("filename", "url", "sha256", "size")}
                     for name, item in lock["archives"].items()},
        "installRelativePath": str(install_relative(lock)),
        "tree": identity,
        "licenses": [{k: e[k] for k in ("component", "license", "path", "sha256")} for e in lock["licenses"]],
        "lookup": "mscoree: HKCU\\Software\\Wine\\Mono RuntimePath, then %WINEDATADIR%\\mono\\"
                  f"wine-mono-{lock['version']} (ntdll: <runtime>/share/wine)",
    }


def materialize(lock_path: Path, archives_dir: Path, output: Path, emit_lock: Path | None,
                trim: bool = True) -> None:
    global _RECORD_LOCK
    _RECORD_LOCK = emit_lock is not None
    lock = _load_lock(lock_path, allow_unrecorded=_RECORD_LOCK)
    archives_root = _safe_root(archives_dir, "archive directory")
    output = output.expanduser().absolute()
    if output.exists() or output.is_symlink():
        raise HarnessError("refusing existing output")
    output = _safe_root(output, "output", must_exist=False)
    if _within(output, archives_root) or _within(archives_root, output):
        raise HarnessError("output and archives must not be nested")
    binary = _archive(lock, archives_root, "binary")
    source = _archive(lock, archives_root, "source")
    output.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{output.name}.", dir=output.parent))
    try:
        tree_root = staging / "mono" / f"wine-mono-{lock['version']}"
        _extract_binary(binary, lock["archives"]["binary"]["topDirectory"], tree_root)
        if _RECORD_LOCK:
            _check_tree(tree_root, lock, trimmed=False)
        if trim:
            _trim(tree_root, lock)
        identity = _check_tree(tree_root, lock, trimmed=trim)
        _extract_licenses(source, lock["archives"]["source"]["topDirectory"], lock["licenses"],
                          staging / "licenses")
        _check_licenses(staging / "licenses", lock)
        if _RECORD_LOCK:
            assert emit_lock is not None
            emit_lock.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
            shutil.copyfile(emit_lock, staging / EMBEDDED_LOCK)
        else:
            shutil.copyfile(DEFAULT_LOCK, staging / EMBEDDED_LOCK)
        evidence = _evidence(lock, identity, trim)
        evidence["lock"]["sha256"] = sha256_file(staging / EMBEDDED_LOCK)
        (staging / EVIDENCE).write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _seal(staging)
        staging.rename(output)
    except BaseException:
        _unseal(staging)
        shutil.rmtree(staging, ignore_errors=True)
        raise


# --------------------------------------------------------------------- validate

def _validate_parts(tree_root: Path, licenses: Path, provenance: Path, lock: dict[str, Any]) -> None:
    if sha256_file(_regular(provenance / EMBEDDED_LOCK, "embedded lock")) != sha256_file(DEFAULT_LOCK):
        raise HarnessError("embedded lock differs from repository lock")
    evidence = json.loads(_regular(provenance / EVIDENCE, "evidence").read_text(encoding="utf-8"))
    trimmed = evidence.get("trimmed")
    if evidence.get("kind") != EVIDENCE_KIND or evidence.get("version") != lock["version"] or \
            evidence.get("lock", {}).get("sha256") != sha256_file(DEFAULT_LOCK) or \
            not isinstance(trimmed, bool) or evidence.get("tree") != lock[_tree_key(trimmed)] or \
            evidence.get("trimmedDirectories") != (lock["trim"]["directories"] if trimmed else []):
        raise HarnessError("evidence binding differs")
    _check_tree(tree_root, lock, trimmed)
    _check_licenses(licenses, lock)
    for root in (tree_root, licenses, provenance):
        _validate_sealed(root)


def validate_output(output: Path, repository_lock: Path = DEFAULT_LOCK) -> list[str]:
    try:
        lock = _load_lock(repository_lock)
        root = _safe_root(output, "output")
        if {p.name for p in root.iterdir()} != {"mono", "licenses", EMBEDDED_LOCK, EVIDENCE}:
            raise HarnessError("output contains unexpected top-level entries")
        if {p.name for p in (root / "mono").iterdir()} != {f"wine-mono-{lock['version']}"}:
            raise HarnessError("output mono directory contains unexpected entries")
        _validate_parts(root / "mono" / f"wine-mono-{lock['version']}", root / "licenses", root, lock)
    except (HarnessError, OSError, json.JSONDecodeError) as exc:
        return [str(exc)]
    return []


def _utf16_strings(path: Path) -> set[str]:
    data = path.read_bytes()
    return {m.group().decode("utf-16le") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", data)}


def validate_wine_expectation(root: Path, lock: dict[str, Any]) -> None:
    """Every installed mscoree must look for exactly the shipped version."""
    needle = f"\\wine-mono-{lock['version']}"
    checked = 0
    for relative in MSCOREE_CONSUMERS:
        path = root / relative
        if not path.exists():
            continue
        strings = _utf16_strings(_regular(path, relative))
        if needle not in strings:
            found = sorted(s for s in strings if s.startswith("\\wine-mono-"))
            raise HarnessError(f"{relative} expects {found or 'no Wine Mono'}, not wine-mono-{lock['version']}")
        checked += 1
    if not checked:
        raise HarnessError("install root has no mscoree.dll to check the Wine Mono version against")


def validate_installed(root: Path, repository_lock: Path = DEFAULT_LOCK) -> list[str]:
    try:
        lock = _load_lock(repository_lock)
        root = _safe_root(root, "install root")
        parent = _product(root, MONO_PARENT_RELATIVE)
        if {p.name for p in parent.iterdir()} != {f"wine-mono-{lock['version']}"}:
            raise HarnessError("share/wine/mono contains unexpected entries")
        _validate_parts(_product(root, install_relative(lock)), _product(root, LICENSE_RELATIVE),
                        _product(root, PROVENANCE_RELATIVE), lock)
        validate_wine_expectation(root, lock)
    except (HarnessError, OSError, json.JSONDecodeError) as exc:
        return [str(exc)]
    return []


# ---------------------------------------------------------------------- install

def install(materialization: Path, root: Path, repository_lock: Path = DEFAULT_LOCK) -> None:
    """Copy the published Wine Mono into a Wine install (or runtime) root."""
    errors = validate_output(materialization, repository_lock)
    if errors:
        raise HarnessError("materialization validation failed: " + "; ".join(errors))
    lock = _load_lock(repository_lock)
    materialization = _safe_root(materialization, "materialization")
    root = _safe_root(root, "install root")
    share_wine = _product(root, PurePosixPath("share/wine"))
    if not (share_wine / "wine.inf").is_file():
        raise HarnessError("install root lacks share/wine/wine.inf")
    mono_parent = _product(root, MONO_PARENT_RELATIVE)
    provenance = _product(root, PROVENANCE_RELATIVE)
    licenses = _product(root, LICENSE_RELATIVE)
    if mono_parent.exists() or provenance.exists() or licenses.exists():
        raise HarnessError("install root already contains a Wine Mono destination")
    shutil.copytree(materialization / "mono", mono_parent, symlinks=True)
    shutil.copytree(materialization / "licenses", licenses, symlinks=False)
    provenance.mkdir(parents=True)
    for name in (EMBEDDED_LOCK, EVIDENCE):
        shutil.copyfile(materialization / name, provenance / name)
    for tree in (mono_parent, provenance, licenses):
        _seal(tree)
    errors = validate_installed(root, repository_lock)
    if errors:
        raise HarnessError("installed Wine Mono is invalid: " + "; ".join(errors))


def seal_installed(root: Path) -> None:
    """Re-seal an installed Wine Mono after a copy made it writable.

    assemble_candidate stages the Wine install with ``chmod -R u+w`` (for
    signing); the published Mono trees must be read-only again before
    ``manifest_section`` validates them.
    """
    root = _safe_root(root, "install root")
    for relative in (MONO_PARENT_RELATIVE, PROVENANCE_RELATIVE, LICENSE_RELATIVE):
        tree = _product(root, relative)
        if tree.exists():
            _seal(tree)


def manifest_section(root: Path, repository_lock: Path = DEFAULT_LOCK) -> dict[str, Any]:
    """The ``wineMonoBundle`` declaration for ProtonMacRuntime.json.

    Mirrors ``WineMonoBundleManifest`` in
    ``Sources/ProtonMacCore/Runtime/WineMonoBundle.swift``.
    """
    errors = validate_installed(root, repository_lock)
    if errors:
        raise HarnessError("installed Wine Mono is invalid: " + "; ".join(errors))
    lock = _load_lock(repository_lock)
    mono = install_relative(lock)
    evidence = json.loads((root / PROVENANCE_RELATIVE / EVIDENCE).read_text(encoding="utf-8"))
    tree = lock[_tree_key(evidence["trimmed"])]
    return {
        "schemaVersion": 1,
        "version": lock["version"],
        "installRelativePath": str(mono),
        "lockRelativePath": str(PROVENANCE_RELATIVE / EMBEDDED_LOCK),
        "lockSha256": sha256_file(root / PROVENANCE_RELATIVE / EMBEDDED_LOCK),
        "evidenceRelativePath": str(PROVENANCE_RELATIVE / EVIDENCE),
        "evidenceSha256": sha256_file(root / PROVENANCE_RELATIVE / EVIDENCE),
        "licenseRelativePath": str(LICENSE_RELATIVE),
        "trimmed": evidence["trimmed"],
        "treeSha256": tree["treeSha256"],
        "fileCount": tree["files"],
        "symlinkCount": tree["symlinks"],
        "totalBytes": tree["bytes"],
        "keyFiles": [
            {"relativePath": str(mono / name), "sha256": tree["keyFileSha256"][name]}
            for name in KEY_FILES
        ],
    }


def _refresh_runtime_metadata(root: Path, section: dict[str, Any]) -> None:
    """Scratch retrofit only: declare the bundle and re-hash CHECKSUMS.sha256."""
    manifest_path = root / "ProtonMacRuntime.json"
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["wineMonoBundle"] = section
        manifest.setdefault("provenance", {}).update({
            "wineMonoLockFile": section["lockRelativePath"],
            "wineMonoLockSha256": section["lockSha256"],
            "wineMonoEvidenceFile": section["evidenceRelativePath"],
            "wineMonoEvidenceSha256": section["evidenceSha256"],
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


def retrofit(materialization: Path, root: Path, repository_lock: Path = DEFAULT_LOCK) -> dict[str, Any]:
    """Install into a scratch runtime *copy* and declare it in its manifest."""
    root = _safe_root(root, "runtime root")
    parents = [root / "share", root / "share/wine", root / "share/protonmac", root / "share/licenses"]
    modes = {p: stat.S_IMODE(p.stat().st_mode) for p in parents if p.is_dir()}
    for path in modes:
        path.chmod(modes[path] | stat.S_IWUSR)
    try:
        install(materialization, root, repository_lock)
    finally:
        for path, mode in modes.items():
            path.chmod(mode)
    section = manifest_section(root, repository_lock)
    _refresh_runtime_metadata(root, section)
    return section


# ------------------------------------------------------------------------- main

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--archive-directory", type=Path,
                        help="directory holding the locked binary and source tarballs")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    parser.add_argument("--emit-lock", type=Path, help="record observed tree and licence identities")
    parser.add_argument("--no-trim", action="store_true",
                        help="keep the compile-time-only directories (lock trim.directories)")
    parser.add_argument("--validate", action="store_true")
    parser.add_argument("--install-wine-runtime", type=Path)
    parser.add_argument("--validate-wine-runtime", type=Path)
    parser.add_argument("--retrofit-runtime", type=Path,
                        help="install into a scratch runtime copy and declare it in its manifest")
    parser.add_argument("--manifest-section", type=Path, help="print the wineMonoBundle declaration")
    args = parser.parse_args()
    modes = [args.validate, args.install_wine_runtime, args.validate_wine_runtime,
             args.retrofit_runtime, args.manifest_section]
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
        section = retrofit(args.output, args.retrofit_runtime, args.lock)
        print(json.dumps({k: section[k] for k in ("version", "installRelativePath", "treeSha256",
                                                  "fileCount", "totalBytes")}, indent=2))
        return 0
    if args.manifest_section:
        print(json.dumps(manifest_section(args.manifest_section, args.lock), indent=2, sort_keys=True))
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
    if not args.output or not args.archive_directory:
        parser.error("--archive-directory and --output are required")
    materialize(args.lock, args.archive_directory, args.output, args.emit_lock, trim=not args.no_trim)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except HarnessError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)
