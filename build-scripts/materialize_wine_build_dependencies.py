#!/usr/bin/env python3
"""Build and publish a pinned, non-deployable FreeType/libpng Wine input."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent))
from _harness import HarnessError, arm64_macho_slices, sha256_file  # noqa: E402
from macho_reproducibility import _ad_hoc_sign, _normalize_reproducible_uuid  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LOCK = ROOT / "Config/arm64ec-fex/ProtonMacWineBuildDependencies.lock.json"
COMPONENTS = ("libpng", "freetype")
# The macOS SDK this dependency closure is locked to.  Bumping it is a
# deliberate re-baseline: the built dylibs carry the SDK in their
# LC_BUILD_VERSION, so every recorded artifact hash changes with it.  Use
# --emit-lock to observe the new values, install the emitted lock, then re-run
# strictly (the default) so the result is fully verified against it.
EXPECTED_SDK_VERSION = "26.5"
# When set (--emit-lock), artifact identity mismatches are recorded into the
# in-memory lock instead of failing.  Never set during a normal build.
_RECORD_LOCK: bool = False
EVIDENCE = "WineBuildDependencyEvidence.json"
EMBEDDED_LOCK = DEFAULT_LOCK.name
WINE_RUNTIME_RELATIVE = Path("lib/wine/aarch64-unix")
WINE_PROVENANCE_RELATIVE = Path("share/protonmac/wine-build-dependencies")
LIVE_ROOT = Path.home() / "Library/Application Support/ProtonMac/Runtimes"
TOOLS = {"cmake": Path("/opt/homebrew/bin/cmake"), "compiler": Path("/usr/bin/clang"), "make": Path("/usr/bin/make")}
COMMON = ["-G", "Unix Makefiles", "-DCMAKE_MAKE_PROGRAM=/usr/bin/make", "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_OSX_ARCHITECTURES=arm64", "-DCMAKE_OSX_DEPLOYMENT_TARGET=14.0", "-DCMAKE_C_COMPILER=/usr/bin/clang", "-DCMAKE_C_FLAGS_RELEASE=-O2 -DNDEBUG -ffile-prefix-map=$BUILD_ROOT=/protonmac/wine-build-deps/build", "-DCMAKE_INSTALL_NAME_DIR=@rpath", "-DCMAKE_BUILD_WITH_INSTALL_NAME_DIR=ON", "-DCMAKE_SKIP_BUILD_RPATH=TRUE", "-DCMAKE_IGNORE_PREFIX_PATH=/opt/homebrew;/usr/local"]
LIBPNG = ["-DPNG_SHARED=ON", "-DPNG_STATIC=OFF", "-DPNG_FRAMEWORK=OFF", "-DPNG_TESTS=OFF", "-DPNG_TOOLS=OFF", "-DPNG_HARDWARE_OPTIMIZATIONS=ON"]
FREETYPE = ["-DBUILD_SHARED_LIBS=ON", "-DFT_REQUIRE_ZLIB=TRUE", "-DFT_REQUIRE_BZIP2=TRUE", "-DFT_REQUIRE_PNG=TRUE", "-DFT_DISABLE_HARFBUZZ=TRUE", "-DFT_DISABLE_BROTLI=TRUE", "-DPKG_CONFIG_EXECUTABLE=/usr/bin/false"]
ENVIRONMENT = {"LANG":"C", "LC_ALL":"C", "MACOSX_DEPLOYMENT_TARGET":"14.0", "SOURCE_DATE_EPOCH":"0", "ZERO_AR_DATE":"1"}
SOURCE_CONTRACT_SHA256 = {"libpng":"521ea16011ef8e791c4ff329fd9a47bb30db18a439a5beb287e8c3d8afdf75d3", "freetype":"9be19ddcc258133749cfb0a57bc31e4e5ec309786e7c87482cc383a5e1563b1c"}


def _child_environment(environment: dict[str, str]) -> dict[str, str]:
    """Preserve an explicit Xcode selection without extending the lock contract."""
    result = dict(environment)
    if (developer_dir := os.environ.get("DEVELOPER_DIR")) is not None:
        result["DEVELOPER_DIR"] = developer_dir
    # An explicit SDK selection passes through too: when a newer Command Line Tools SDK is installed beside the
    # locked Xcode one, the bare compiler picks the newer SDK, which the Xcode linker cannot read. The lock still
    # verifies the SDK version through xcrun.
    if (sdkroot := os.environ.get("SDKROOT")) is not None:
        result["SDKROOT"] = sdkroot
    return result


def _within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return True


def _canonical(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _regular(path: Path, label: str) -> Path:
    if path.is_symlink() or not path.is_file():
        raise HarnessError(f"{label} must be a regular non-symlink file")
    resolved = path.resolve(strict=True)
    if resolved.stat().st_nlink != 1:
        raise HarnessError(f"{label} must not be hard-linked")
    return resolved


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


def validate_lock(lock: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    identity = {"schemaVersion":1, "kind":"protonmac-wine-build-dependency-lock", "stage":"build-input", "deployable":False, "architecture":"arm64", "minimumMacOS":"14.0", "sdkVersion":EXPECTED_SDK_VERSION}
    if set(lock) != {*identity, "build", "sources"} or any(lock.get(k) != v for k, v in identity.items()):
        errors.append("top-level contract is invalid")
    build = lock.get("build")
    if not isinstance(build, dict) or build != {"commonCMakeArguments":COMMON, "environment":ENVIRONMENT, "freetypeCMakeArguments":FREETYPE, "independentBuildCount":2, "libpngCMakeArguments":LIBPNG, "uuidNormalization":"sha256-zero-uuid-and-code-signature-v1"}:
        errors.append("build contract is invalid")
    sources = lock.get("sources")
    if not isinstance(sources, dict) or set(sources) != set(COMPONENTS):
        return errors + ["sources must be exact"]
    for name, expected_hash in SOURCE_CONTRACT_SHA256.items():
        source = sources[name]
        if not isinstance(source, dict) or _canonical(source) != expected_hash:
            errors.append(f"{name} source contract is invalid")
    return errors


def _paths(archives: Path, output: Path) -> tuple[Path, Path]:
    if archives.is_symlink() or not archives.is_dir():
        raise HarnessError("source archive directory must be a real directory")
    if output.is_symlink() or output.exists():
        raise HarnessError("refusing existing output")
    archive_root = archives.resolve(strict=True)
    # Preserve the caller's absolute spelling for relocatable pkg-config files
    # (notably /tmp rather than its /private/tmp canonicalization on macOS).
    spelling = output.expanduser().absolute()
    current = Path(spelling.anchor)
    for part in spelling.parent.parts[1:]:
        current /= part
        if current.is_symlink() and current not in {Path("/tmp"), Path("/var")}:
            raise HarnessError("output parent must not contain a symlink")
    resolved_destination = spelling.parent.resolve(strict=True) / spelling.name
    for path in (archive_root, resolved_destination):
        if _within(path, Path("/Volumes")):
            from build_scratch import require_approved_external_build_path
            require_approved_external_build_path(path)
    if _within(resolved_destination, LIVE_ROOT.resolve()):
        raise HarnessError("refusing live runtime destination")
    if _within(resolved_destination, archive_root) or _within(archive_root, resolved_destination):
        raise HarnessError("output and archives must not be nested")
    return archive_root, spelling


def _archives(lock: dict[str, Any], root: Path) -> dict[str, Path]:
    result = {}
    for name in COMPONENTS:
        path = _regular(root / lock["sources"][name]["archiveFilename"], f"{name} archive")
        if not _within(path, root) or sha256_file(path) != lock["sources"][name]["sha256"]:
            raise HarnessError(f"{name} archive checksum does not match lock")
        result[name] = path
    return result


def _extract(lock: dict[str, Any], archives: dict[str, Path], destination: Path) -> dict[str, Path]:
    destination.mkdir(parents=True)
    destination = destination.resolve(strict=True)
    result = {}
    for name, archive in archives.items():
        with tarfile.open(archive, "r:xz") as tar:
            members = tar.getmembers()
            for member in members:
                target = (destination / member.name).resolve()
                if member.name.startswith("/") or not _within(target, destination) or member.issym() or member.islnk() or member.isdev():
                    raise HarnessError(f"unsafe {name} archive member")
            tar.extractall(destination, members=members, filter="data")
        source = destination / lock["sources"][name]["sourceDirectory"]
        if source.is_symlink() or not source.is_dir():
            raise HarnessError(f"{name} archive source directory missing")
        result[name] = source
    return result


def _run(arguments: list[str], env: dict[str, str] | None = None) -> str:
    if any("curl" in argument or "wget" in argument or argument.startswith("http") for argument in arguments):
        raise HarnessError("network command prohibited")
    result = subprocess.run(arguments, capture_output=True, text=True, env=env, check=False)
    if result.returncode:
        raise HarnessError((result.stderr or result.stdout or "command failed").strip())
    return result.stdout


def _toolchain(lock: dict[str, Any]) -> dict[str, Any]:
    cmake = TOOLS["cmake"]
    resolved_cmake = cmake.resolve(strict=True)
    if not cmake.is_file() or not resolved_cmake.is_file() or not _within(resolved_cmake, Path("/opt/homebrew/Cellar/cmake")):
        raise HarnessError("locked cmake tool is missing or unsafe")
    resolved = {"cmake": resolved_cmake}
    for name in ("compiler", "make"):
        tool = TOOLS[name]
        if tool.is_symlink() or not tool.is_file() or tool.resolve(strict=True) != tool:
            raise HarnessError(f"locked {name} tool is missing or unsafe")
        resolved[name] = tool
    sdk = Path(_run(["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path"]).strip())
    version = _run(["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-version"]).strip()
    if version != lock["sdkVersion"] or not sdk.is_dir():
        raise HarnessError(f"locked macOS SDK {lock['sdkVersion']} is unavailable")
    return {name:{"path":str(path), "sha256":sha256_file(path), "version":_run([str(path), "--version"]).splitlines()[0]} for name, path in resolved.items()} | {"sdk":{"path":str(sdk.resolve()), "version":version}}


def _metadata(path: Path, sdk: str) -> dict[str, Any]:
    dylib = _regular(path, "dylib")
    slices = arm64_macho_slices(dylib)
    if len(slices) != 1 or slices[0].file_type != 6 or slices[0].minimum_macos != (14, 0, 0) or slices[0].sdk_macos != tuple(map(int, sdk.split("."))) + (0,):
        raise HarnessError("dylib is not a thin ARM64 macOS 14 SDK-pinned dylib")
    ids = [line.strip() for line in _run(["/usr/bin/otool", "-D", str(dylib)]).splitlines()[1:] if line.strip()]
    if len(ids) != 1:
        raise HarnessError("dylib must have exactly one install name")
    dependencies = [line.strip().split(" (compatibility version", 1)[0] for line in _run(["/usr/bin/otool", "-L", str(dylib)]).splitlines()[1:]]
    dependencies = sorted(dependency for dependency in dependencies if dependency and dependency != ids[0])
    return {"architecture":"arm64", "minimumMacOS":"14.0.0", "sdkMacOS":sdk + ".0", "installName":ids[0], "dependencies":dependencies, "sha256":sha256_file(dylib)}


def _assert_contract(path: Path, source: dict[str, Any], rewritten: bool, sdk: str) -> dict[str, Any]:
    metadata = _metadata(path, sdk)
    phase = "postRewrite" if rewritten else "preRewrite"
    if metadata["installName"] != source[phase + "InstallName"] or metadata["dependencies"] != source[phase + "Dependencies"]:
        raise HarnessError(f"{path.name} {phase} contract differs")
    return metadata


def _signature(path: Path) -> dict[str, Any]:
    result = subprocess.run(["/usr/bin/codesign", "-d", "--verbose=4", str(path)], capture_output=True, text=True, check=False)
    description = result.stderr or result.stdout
    match = re.search(r"^CDHash=([0-9a-f]+)$", description, re.MULTILINE)
    if result.returncode or "Signature=adhoc" not in description or not match:
        raise HarnessError("runtime dylib is not ad-hoc signed")
    return {"kind":"adhoc", "timestamp":False, "cdhash":match.group(1)}


def _build(lock: dict[str, Any], sources: dict[str, Path], root: Path, toolchain: dict[str, Any], jobs: int) -> dict[str, dict[str, Any]]:
    install = root / "install"
    install.mkdir(parents=True)
    env = _child_environment({"PATH":"/opt/homebrew/bin:/usr/bin:/bin", "HOME":str(Path.home()), **lock["build"]["environment"]})
    common = [argument.replace("$BUILD_ROOT", str(root)) for argument in COMMON] + [f"-DCMAKE_INSTALL_PREFIX={install}", f"-DCMAKE_OSX_SYSROOT={toolchain['sdk']['path']}"]
    def configure(source: Path, build: Path, arguments: list[str]) -> None:
        cmake = toolchain["cmake"]["path"]
        _run([cmake, "-S", str(source), "-B", str(build), *common, *arguments], env)
        _run([cmake, "--build", str(build), "--parallel", str(jobs)], env)
        _run([cmake, "--install", str(build)], env)
    configure(sources["libpng"], root / "libpng-build", LIBPNG)
    configure(sources["freetype"], root / "freetype-build", [*FREETYPE, f"-DCMAKE_PREFIX_PATH={install}", f"-DPNG_ROOT={install}"])
    result = {}
    for name in COMPONENTS:
        source = lock["sources"][name]
        artifact = _regular(install / "lib" / source["artifactFilename"], f"built {name}")
        linker = _assert_contract(artifact, source, False, lock["sdkVersion"])
        normalized = _normalize_reproducible_uuid(artifact)
        metadata = _assert_contract(artifact, source, False, lock["sdkVersion"])
        if _RECORD_LOCK:
            source["normalizedBuildSha256"] = metadata["sha256"]
            source["normalizedUUID"] = normalized["normalizedUUID"]
            source["preRewriteDependencies"] = metadata["dependencies"]
        elif metadata["sha256"] != source["normalizedBuildSha256"] or normalized["normalizedUUID"] != source["normalizedUUID"]:
            raise HarnessError(f"{name} normalized artifact differs from lock")
        result[name] = {"path":artifact, "metadata":metadata, "linkerOutput":linker, "uuidNormalization":normalized, "install":install}
    return result


def _rewrite_metadata(prefix: Path, old_root: Path, final_prefix: Path) -> list[dict[str, str]]:
    rewrites = []
    old, new = str(old_root), str(final_prefix)
    for path in prefix.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if old in text:
            replacement = text.replace(old, new)
            path.write_text(replacement, encoding="utf-8")
            rewrites.append({"relativePath":str(path.relative_to(prefix)), "from":old, "to":new, "sha256":sha256_file(path)})
    return sorted(rewrites, key=lambda value: value["relativePath"])


def _tree_manifest(root: Path, *, text_root: Path | None = None, reject_links: bool = False) -> list[dict[str, str]]:
    """Return a deterministic inventory and reject unsafe publication entries."""
    root = root.resolve(strict=True)
    entries: list[dict[str, str]] = []
    for path in sorted(root.rglob("*"), key=lambda item: str(item.relative_to(root))):
        relative = str(path.relative_to(root))
        info = path.lstat()
        mode = format(stat.S_IMODE(info.st_mode), "04o")
        if path.is_symlink():
            if reject_links:
                raise HarnessError(f"published tree contains symlink: {relative}")
            entries.append({"relativePath":relative, "type":"symlink", "mode":mode, "target":os.readlink(path)})
        elif path.is_dir():
            entries.append({"relativePath":relative, "type":"directory", "mode":mode})
        elif path.is_file():
            if info.st_nlink != 1:
                raise HarnessError(f"published tree contains hardlink: {relative}")
            digest = sha256_file(path)
            if text_root is not None:
                try:
                    content = path.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    pass
                else:
                    content = content.replace(str(text_root), "$BUILD_INSTALL_ROOT")
                    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
            entries.append({"relativePath":relative, "type":"file", "mode":mode, "sha256":digest})
        else:
            raise HarnessError(f"published tree contains unsupported entry: {relative}")
    return entries


def _publish(lock: dict[str, Any], first: dict[str, Any], second: dict[str, Any], output: Path, toolchain: dict[str, Any]) -> None:
    for name in COMPONENTS:
        if first[name]["path"].read_bytes() != second[name]["path"].read_bytes():
            raise HarnessError(f"independent {name} builds are not byte-identical")
    first_prefix = _tree_manifest(first["libpng"]["install"], text_root=first["libpng"]["install"])
    second_prefix = _tree_manifest(second["libpng"]["install"], text_root=second["libpng"]["install"])
    if first_prefix != second_prefix:
        raise HarnessError("independent normalized build prefixes are not byte-identical")
    stage = Path(tempfile.mkdtemp(prefix=f".{output.name}.tmp-", dir=output.parent))
    try:
        prefix, runtime = stage / "prefix", stage / "runtime"
        shutil.copytree(first["libpng"]["install"], prefix, symlinks=False)
        metadata_rewrites = _rewrite_metadata(prefix, first["libpng"]["install"], output / "prefix")
        for path in prefix.rglob("*"):
            path.chmod(0o555 if path.is_dir() else 0o444)
        prefix.chmod(0o555)
        prefix_manifest = _tree_manifest(prefix, reject_links=True)
        runtime.mkdir()
        transformations = []
        for name in COMPONENTS:
            source = lock["sources"][name]
            destination = runtime / source["destinationFilename"]
            shutil.copy2(first[name]["path"], destination)
            changes = zip(sorted(set(source["preRewriteDependencies"]) - set(source["postRewriteDependencies"])), sorted(set(source["postRewriteDependencies"]) - set(source["preRewriteDependencies"])))
            command = ["/usr/bin/install_name_tool", "-id", source["postRewriteInstallName"]]
            for before, after in changes:
                command.extend(["-change", before, after])
            _run([*command, str(destination)])
            signature = _ad_hoc_sign(destination)
            post = _assert_contract(destination, source, True, lock["sdkVersion"])
            if _RECORD_LOCK:
                source["runtimeSha256"] = post["sha256"]
                source["postRewriteDependencies"] = post["dependencies"]
            elif post["sha256"] != source["runtimeSha256"]:
                raise HarnessError(f"{name} runtime rewrite differs from lock")
            transformations.append({"component":name, "preRewrite":first[name]["metadata"], "postRewrite":post, "signature":signature})
        shutil.copy2(DEFAULT_LOCK, stage / EMBEDDED_LOCK)
        evidence = {"schemaVersion":1, "kind":"protonmac-wine-build-dependency-evidence", "stage":"build-input", "deployable":False, "lock":{"relativePath":EMBEDDED_LOCK, "sha256":sha256_file(stage / EMBEDDED_LOCK)}, "sources":{name:{key:lock["sources"][name][key] for key in ("version", "url", "archiveFilename", "sha256")} for name in COMPONENTS}, "toolchain":toolchain, "buildContract":lock["build"], "builds":[{name:first[name]["metadata"] for name in COMPONENTS}, {name:second[name]["metadata"] for name in COMPONENTS}], "prefix":{"include":"prefix/include", "lib":"prefix/lib", "pkgconfig":"prefix/lib/pkgconfig"}, "prefixManifest":prefix_manifest, "metadataRewrites":metadata_rewrites, "runtimeTransformations":transformations, "runtimeTransformationSha256":_canonical(transformations)}
        (stage / EVIDENCE).write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
        for path in stage.rglob("*"):
            path.chmod(0o555 if path.is_dir() else 0o444)
        stage.chmod(0o555)
        if output.exists() or output.is_symlink():
            raise HarnessError("output appeared during publication")
        os.rename(stage, output)
    except Exception:
        shutil.rmtree(stage, ignore_errors=True)
        raise


def _validate_metadata_rewrites(root: Path, evidence: dict[str, Any], published_prefix: Path) -> None:
    prefix = root / "prefix"
    rewrites = evidence.get("metadataRewrites")
    if not isinstance(rewrites, list):
        raise HarnessError("metadata rewrite evidence is invalid")
    for rewrite in rewrites:
        if set(rewrite) != {"relativePath", "from", "to", "sha256"} or rewrite["to"] != str(published_prefix):
            raise HarnessError("metadata rewrite record is invalid")
        path = _regular(prefix / rewrite["relativePath"], "rewritten metadata")
        if sha256_file(path) != rewrite["sha256"] or rewrite["from"] in path.read_text(encoding="utf-8"):
            raise HarnessError("rewritten metadata differs")
    for path in prefix.rglob("*"):
        if path.is_file() and not path.is_symlink():
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if "/protonmac-wine-build-deps-" in text or ".tmp-" in text:
                raise HarnessError("prefix contains stale temporary path")


def _expected_build_metadata(lock: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        name: {
            "architecture": "arm64",
            "minimumMacOS": "14.0.0",
            "sdkMacOS": lock["sdkVersion"] + ".0",
            "installName": lock["sources"][name]["preRewriteInstallName"],
            "dependencies": lock["sources"][name]["preRewriteDependencies"],
            "sha256": lock["sources"][name]["normalizedBuildSha256"],
        }
        for name in COMPONENTS
    }


def _validate_immutable_tree(root: Path) -> None:
    _tree_manifest(root, reject_links=True)
    for path in [root, *root.rglob("*")]:
        if path.is_file() and path.lstat().st_nlink != 1:
            raise HarnessError("published output contains hardlink")
        if path.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
            raise HarnessError("published output is writable")


def validate_output(output: Path, repository_lock: Path = DEFAULT_LOCK) -> list[str]:
    try:
        if output.is_symlink():
            raise HarnessError("output must not be a symlink")
        spelling = output.expanduser().absolute()
        current = Path(spelling.anchor)
        for part in spelling.parent.parts[1:]:
            current /= part
            if current.is_symlink() and current not in {Path("/tmp"), Path("/var")}:
                raise HarnessError("output parent must not contain a symlink")
        root = output.resolve(strict=True)
        if not root.is_dir() or _within(root, LIVE_ROOT.resolve()):
            raise HarnessError("output is not a directory")
        expected_top_level = {
            root / "prefix",
            root / "runtime",
            root / EMBEDDED_LOCK,
            root / EVIDENCE,
        }
        if set(root.iterdir()) != expected_top_level:
            raise HarnessError("output contains unexpected top-level entries")
        lock = _load_lock(repository_lock)
        embedded = _regular(root / EMBEDDED_LOCK, "embedded lock")
        if sha256_file(embedded) != sha256_file(DEFAULT_LOCK):
            raise HarnessError("embedded lock differs")
        evidence = json.loads(_regular(root / EVIDENCE, "evidence").read_text())
        required = {"schemaVersion", "kind", "stage", "deployable", "lock", "sources", "toolchain", "buildContract", "builds", "prefix", "prefixManifest", "metadataRewrites", "runtimeTransformations", "runtimeTransformationSha256"}
        if set(evidence) != required or {key:evidence.get(key) for key in ("schemaVersion", "kind", "stage", "deployable")} != {"schemaVersion":1, "kind":"protonmac-wine-build-dependency-evidence", "stage":"build-input", "deployable":False}:
            raise HarnessError("evidence schema differs")
        if evidence["lock"] != {"relativePath":EMBEDDED_LOCK, "sha256":sha256_file(embedded)} or evidence["sources"] != {name:{key:lock["sources"][name][key] for key in ("version", "url", "archiveFilename", "sha256")} for name in COMPONENTS} or evidence["buildContract"] != lock["build"] or evidence["prefix"] != {"include":"prefix/include", "lib":"prefix/lib", "pkgconfig":"prefix/lib/pkgconfig"}:
            raise HarnessError("evidence binding differs")
        if evidence["toolchain"] != _toolchain(lock) or evidence["builds"] != [_expected_build_metadata(lock), _expected_build_metadata(lock)]:
            raise HarnessError("toolchain or build evidence differs")
        runtime = root / "runtime"
        expected_runtime = {runtime / lock["sources"][name]["destinationFilename"] for name in COMPONENTS}
        if not runtime.is_dir() or set(runtime.iterdir()) != expected_runtime:
            raise HarnessError("runtime contains unexpected files")
        transformations = evidence["runtimeTransformations"]
        if not isinstance(transformations, list) or evidence["runtimeTransformationSha256"] != _canonical(transformations):
            raise HarnessError("runtime transformation evidence differs")
        by_component = {entry.get("component"):entry for entry in transformations if isinstance(entry, dict)}
        if set(by_component) != set(COMPONENTS) or len(by_component) != len(transformations):
            raise HarnessError("runtime transformations are incomplete")
        for name in COMPONENTS:
            source, path, entry = lock["sources"][name], runtime / lock["sources"][name]["destinationFilename"], by_component[name]
            if set(entry) != {"component", "preRewrite", "postRewrite", "signature"}:
                raise HarnessError("runtime transformation entry keys differ")
            post = _assert_contract(path, source, True, lock["sdkVersion"])
            if post["sha256"] != source["runtimeSha256"] or entry.get("postRewrite") != post or entry.get("preRewrite") != {"architecture":"arm64", "minimumMacOS":"14.0.0", "sdkMacOS":lock["sdkVersion"] + ".0", "installName":source["preRewriteInstallName"], "dependencies":source["preRewriteDependencies"], "sha256":source["normalizedBuildSha256"]}:
                raise HarnessError("runtime transformation record differs")
            _run(["/usr/bin/codesign", "--verify", "--strict", str(path)])
            if entry.get("signature") != _signature(path):
                raise HarnessError("runtime signature record differs")
        for relative in ("prefix/include", "prefix/lib", "prefix/lib/pkgconfig"):
            if not (root / relative).is_dir():
                raise HarnessError("prefix usage path is missing")
        for name in COMPONENTS:
            path = root / "prefix/lib" / lock["sources"][name]["artifactFilename"]
            metadata = _assert_contract(path, lock["sources"][name], False, lock["sdkVersion"])
            if metadata["sha256"] != lock["sources"][name]["normalizedBuildSha256"]:
                raise HarnessError("prefix dylib hash differs")
        if evidence["prefixManifest"] != _tree_manifest(root / "prefix", reject_links=True):
            raise HarnessError("prefix manifest differs")
        _validate_metadata_rewrites(root, evidence, output.expanduser().absolute() / "prefix")
        _validate_immutable_tree(root)
    except (HarnessError, OSError, json.JSONDecodeError) as exc:
        return [str(exc)]
    return []


def _safe_product_root(wine_install: Path) -> Path:
    """Resolve a caller-owned Wine prefix without following an unsafe spelling."""
    if wine_install.is_symlink() or not wine_install.is_dir():
        raise HarnessError("Wine install must be a real directory")
    spelling = wine_install.expanduser().absolute()
    current = Path(spelling.anchor)
    for part in spelling.parts[1:]:
        current /= part
        if current.is_symlink() and current not in {Path("/tmp"), Path("/var")}:
            raise HarnessError("Wine install parent must not contain a symlink")
    root = wine_install.resolve(strict=True)
    if _within(root, LIVE_ROOT.resolve()):
        raise HarnessError("refusing live runtime destination")
    return root


def _product_path(root: Path, relative: Path, label: str) -> Path:
    path = root / relative
    current = root
    for part in relative.parts:
        current /= part
        if current.exists() and current.is_symlink():
            raise HarnessError(f"{label} contains a symlink")
    if not _within(path.resolve(strict=False), root):
        raise HarnessError(f"{label} escapes Wine install")
    return path


def _validate_product_evidence(evidence_path: Path, lock: dict[str, Any], embedded: Path) -> dict[str, Any]:
    try:
        evidence = json.loads(_regular(evidence_path, "installed evidence").read_text())
    except json.JSONDecodeError as exc:
        raise HarnessError(f"invalid installed evidence: {exc}") from exc
    required = {"schemaVersion", "kind", "stage", "deployable", "lock", "sources", "toolchain", "buildContract", "builds", "prefix", "prefixManifest", "metadataRewrites", "runtimeTransformations", "runtimeTransformationSha256"}
    identity = {"schemaVersion": 1, "kind": "protonmac-wine-build-dependency-evidence", "stage": "build-input", "deployable": False}
    if set(evidence) != required or any(evidence.get(key) != value for key, value in identity.items()):
        raise HarnessError("installed evidence schema differs")
    expected_sources = {name: {key: lock["sources"][name][key] for key in ("version", "url", "archiveFilename", "sha256")} for name in COMPONENTS}
    if evidence["lock"] != {"relativePath": EMBEDDED_LOCK, "sha256": sha256_file(embedded)} or evidence["sources"] != expected_sources or evidence["buildContract"] != lock["build"]:
        raise HarnessError("installed evidence binding differs")
    transformations = evidence["runtimeTransformations"]
    if not isinstance(transformations, list) or evidence["runtimeTransformationSha256"] != _canonical(transformations):
        raise HarnessError("installed runtime transformation evidence differs")
    by_component = {entry.get("component"): entry for entry in transformations if isinstance(entry, dict)}
    if set(by_component) != set(COMPONENTS) or len(by_component) != len(transformations):
        raise HarnessError("installed runtime transformations are incomplete")
    for name in COMPONENTS:
        source, entry = lock["sources"][name], by_component[name]
        if set(entry) != {"component", "preRewrite", "postRewrite", "signature"}:
            raise HarnessError("installed runtime transformation keys differ")
        if entry["preRewrite"] != _expected_build_metadata(lock)[name]:
            raise HarnessError("installed runtime pre-rewrite evidence differs")
        expected_post = {"architecture":"arm64", "minimumMacOS":"14.0.0", "sdkMacOS":lock["sdkVersion"] + ".0", "installName":source["postRewriteInstallName"], "dependencies":source["postRewriteDependencies"], "sha256":source["runtimeSha256"]}
        if entry["postRewrite"] != expected_post or entry["signature"].get("kind") != "adhoc" or entry["signature"].get("timestamp") is not False:
            raise HarnessError("installed runtime transformation record differs")
    return evidence


def validate_wine_runtime_dependencies(wine_install: Path, repository_lock: Path = DEFAULT_LOCK) -> list[str]:
    """Validate the copied runtime closure without consulting its source materialization."""
    try:
        root = _safe_product_root(wine_install)
        lock = _load_lock(repository_lock)
        runtime = _product_path(root, WINE_RUNTIME_RELATIVE, "runtime directory")
        provenance = _product_path(root, WINE_PROVENANCE_RELATIVE, "provenance directory")
        if runtime.is_symlink() or not runtime.is_dir() or provenance.is_symlink() or not provenance.is_dir():
            raise HarnessError("installed runtime or provenance directory is unsafe")
        expected_provenance = {provenance / EMBEDDED_LOCK, provenance / EVIDENCE}
        if set(provenance.iterdir()) != expected_provenance:
            raise HarnessError("installed provenance contains unexpected entries")
        embedded = _regular(provenance / EMBEDDED_LOCK, "installed lock")
        if sha256_file(embedded) != sha256_file(_regular(DEFAULT_LOCK, "repository lock")):
            raise HarnessError("installed Wine dependency lock differs from reviewed lock")
        evidence = _validate_product_evidence(provenance / EVIDENCE, lock, embedded)
        for path in [provenance, *provenance.rglob("*")]:
            if path.lstat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
                raise HarnessError("installed provenance is writable")
            if path.is_symlink() or (path.is_file() and path.lstat().st_nlink != 1):
                raise HarnessError("installed provenance contains unsafe link")
            if path.is_file() and stat.S_IMODE(path.lstat().st_mode) != 0o444:
                raise HarnessError("installed provenance file mode differs")
        if stat.S_IMODE(provenance.lstat().st_mode) != 0o555:
            raise HarnessError("installed provenance directory mode differs")
        expected_runtime = {runtime / lock["sources"][name]["destinationFilename"] for name in COMPONENTS}
        if not expected_runtime.issubset(set(runtime.iterdir())):
            raise HarnessError("installed runtime dependencies are missing")
        for name in COMPONENTS:
            source = lock["sources"][name]
            path = _regular(runtime / source["destinationFilename"], f"installed {name} runtime dependency")
            if path.parent != runtime or sha256_file(path) != source["runtimeSha256"]:
                raise HarnessError(f"installed {name} runtime dependency differs from lock")
            if path.lstat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
                raise HarnessError("installed runtime dependency is writable")
            if stat.S_IMODE(path.lstat().st_mode) != 0o444:
                raise HarnessError("installed runtime dependency mode differs")
            post = _assert_contract(path, source, True, lock["sdkVersion"])
            if post["sha256"] != source["runtimeSha256"]:
                raise HarnessError("installed runtime metadata differs")
            _run(["/usr/bin/codesign", "--verify", "--strict", str(path)])
            signature = _signature(path)
            entry = next(entry for entry in evidence["runtimeTransformations"] if entry["component"] == name)
            if entry["signature"] != signature:
                raise HarnessError("installed runtime signature evidence differs")
    except (HarnessError, OSError, json.JSONDecodeError) as exc:
        return [str(exc)]
    return []


def install_wine_runtime_dependencies(materialized_output: Path, wine_install: Path, repository_lock: Path = DEFAULT_LOCK) -> None:
    """Copy the sealed FreeType/libpng runtime closure into a new Wine product slot."""
    errors = validate_output(materialized_output, repository_lock)
    if errors:
        raise HarnessError("sealed materialization is invalid: " + "; ".join(errors))
    root = _safe_product_root(wine_install)
    lock = _load_lock(repository_lock)
    runtime = _product_path(root, WINE_RUNTIME_RELATIVE, "runtime directory")
    provenance = _product_path(root, WINE_PROVENANCE_RELATIVE, "provenance directory")
    if runtime.is_symlink() or not runtime.is_dir():
        raise HarnessError("Wine install lacks safe ARM64 Unix library directory")
    if provenance.exists() or provenance.is_symlink():
        raise HarnessError("Wine install already contains dependency provenance")
    destinations = [runtime / lock["sources"][name]["destinationFilename"] for name in COMPONENTS]
    if any(path.exists() or path.is_symlink() for path in destinations):
        raise HarnessError("Wine install already contains a dependency destination")
    source = materialized_output.resolve(strict=True)
    try:
        for name, destination in zip(COMPONENTS, destinations):
            shutil.copyfile(source / "runtime" / lock["sources"][name]["destinationFilename"], destination)
            destination.chmod(0o444)
        provenance.mkdir(parents=True, mode=0o755)
        for filename in (EMBEDDED_LOCK, EVIDENCE):
            shutil.copyfile(source / filename, provenance / filename)
            (provenance / filename).chmod(0o444)
        provenance.chmod(0o555)
        errors = validate_wine_runtime_dependencies(root, repository_lock)
        if errors:
            raise HarnessError("installed Wine dependency validation failed: " + "; ".join(errors))
    except Exception:
        for path in destinations:
            if path.exists() and path.stat().st_nlink == 1:
                path.unlink()
        if provenance.exists() and not provenance.is_symlink():
            provenance.chmod(0o755)
            shutil.rmtree(provenance, ignore_errors=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-archive-directory", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    parser.add_argument("--validate", action="store_true")
    parser.add_argument("--emit-lock", type=Path,
                        help="SDK re-baseline: record observed artifact identities into a new lock "
                             "instead of asserting them. Install the emitted lock, then re-run "
                             "strictly (no --emit-lock) so the build is fully verified against it.")
    parser.add_argument("--install-wine-runtime", type=Path)
    parser.add_argument("--validate-wine-runtime", type=Path)
    args = parser.parse_args()
    modes = sum(bool(value) for value in (args.validate, args.install_wine_runtime, args.validate_wine_runtime))
    if modes > 1:
        parser.error("--validate, --install-wine-runtime, and --validate-wine-runtime are mutually exclusive")
    if args.install_wine_runtime:
        if args.output is None or args.source_archive_directory is not None:
            parser.error("--install-wine-runtime requires --output and cannot build")
        install_wine_runtime_dependencies(args.output, args.install_wine_runtime, args.lock)
        return 0
    if args.validate_wine_runtime:
        if args.output is not None or args.source_archive_directory is not None:
            parser.error("--validate-wine-runtime validates only a Wine install")
        errors = validate_wine_runtime_dependencies(args.validate_wine_runtime, args.lock)
        print(json.dumps({"valid":not errors, "errors":errors}))
        return 0 if not errors else 1
    if args.validate:
        if args.output is None or args.source_archive_directory is not None:
            parser.error("--validate requires --output and cannot build")
        errors = validate_output(args.output, args.lock)
        print(json.dumps({"valid":not errors, "errors":errors}))
        return 0 if not errors else 1
    if args.output is None or args.source_archive_directory is None or args.jobs < 1:
        parser.error("--source-archive-directory and positive --jobs are required")
    global _RECORD_LOCK
    _RECORD_LOCK = args.emit_lock is not None
    lock = _load_lock(args.lock)
    archive_root, output = _paths(args.source_archive_directory, args.output)
    archives, toolchain = _archives(lock, archive_root), _toolchain(lock)
    # A fixed work directory, not mkdtemp: its path is recorded in the
    # metadata-rewrite evidence that ships in the runtime, so a random name
    # would make two clean builds of one lock differ.
    temporary_root = output.parent / f"protonmac-wine-build-deps-{output.name}.work"
    if temporary_root.exists() or temporary_root.is_symlink():
        raise HarnessError(f"stale dependency work directory: {temporary_root}")
    temporary_root.mkdir()
    try:
        first = _build(lock, _extract(lock, archives, temporary_root / "sources-one"), temporary_root / "build-one", toolchain, args.jobs)
        second = _build(lock, _extract(lock, archives, temporary_root / "sources-two"), temporary_root / "build-two", toolchain, args.jobs)
        _publish(lock, first, second, output, toolchain)
    finally:
        shutil.rmtree(temporary_root, ignore_errors=True)
    if _RECORD_LOCK:
        args.emit_lock.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")
        contracts = {name: _canonical(lock["sources"][name]) for name in COMPONENTS}
        print(json.dumps({"emittedLock": str(args.emit_lock),
                          "sourceContractSha256": contracts}, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except HarnessError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)
