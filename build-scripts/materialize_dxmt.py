#!/usr/bin/env python3
"""Materialize the checksum-locked ProtonMac DXMT public-API patch series.

The supplied DXMT checkout must match the pinned provenance lock and be clean.
It is never edited: the locked Git tree (including its locked submodules) is
archived to a temporary directory, checksum-locked patches are applied there,
and the result is atomically published as a new immutable build input.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import tempfile
from pathlib import Path
from typing import Any

from _harness import (
    HarnessError,
    inspect_source_checkout,
    load_json,
    sha256_file,
    validate_source_lock,
)
from materialize_forks import (
    _archive_checkout,
    _is_at_or_below,
    _normalize_tree_modes,
    _publish_exclusive,
    _reject_unsafe_symlinks,
    _repo_file,
    _run,
    _tree_manifest,
    _verify_required_paths_in_archive,
    _verify_required_paths_in_locked_tree,
)

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LOCK = ROOT / "Config/arm64ec-fex/ProtonMacDXMTPatchSeries.lock.json"
EXPECTED_SERIES_ID = "protonmac-dxmt-public-api-v1"
EXPECTED_COMPONENT = "dxmt"
EXPECTED_BUILD_CONTRACT = {
    "privateMetalAPIsAllowed": False,
    "requiredDefine": "DXMT_NO_PRIVATE_API",
    "requiredHostLinkArguments": ["-Wl,--no-insert-timestamp"],
    "requiredNativeLinkArguments": [
        "-Wl,-reproducible",
        "-Wl,-no_deduplicate",
        "-Wl,-objc_stubs_small",
    ],
    "peTimestampPolicy": "zero-coff-and-debug-directory",
    "metalSourceIdentity": "stdin-with-canonical-prefix-v1",
    "metalCanonicalSourceRoot": "/protonmac/dxmt",
    "nativeBridgeUUIDNormalization": "sha256-zero-uuid-and-code-signature-v1",
    "nativeLinkerIdentity": {
        "project": "ld-1267",
        "build": "16:38:58 Jun  8 2026",
        "sha256": "5897b275efd93b201b6df5832dd541262b3f20f290859ba78f2200a6a66ef38b",
        "xcodeVersion": "26.6",
        "xcodeBuild": "17F113",
        "sdkVersion": "26.5",
    },
    "requiredFixes": [
        "public-api-shader-cache-stub-export",
        "public-api-logic-op-control-flow",
        "versioned-macdrv-metal-bridge-v1-consumer",
        "public-presented-frame-times-jsonl-v1",
        "canonical-metal-stdin-source-v1",
        "content-derived-native-bridge-uuid-v1",
    ],
}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
# Patch 0072 names DXMT's AIR cache table AIRCONV_VERSION * 1000 + a ProtonMac revision.
# The lock's component.airCacheSalt records that revision and the digest of the
# materialized airconv tree it was cut for, so a base bump or patch that changes airconv
# cannot reuse a revision (and serve stale AIR) without failing here first.
AIR_CACHE_SALT_HEADER = "src/dxmt/dxmt_shader_cache.hpp"
AIR_CACHE_SALTED_VERSION = (
    "constexpr int kDXMTShaderCacheVersion = AIRCONV_VERSION * 1000 + kProtonMacAIRCacheRevision;"
)
AIRCONV_TREE = "src/airconv"


def validate_dxmt_patch_series(
    document: dict[str, Any],
    repo_root: Path = ROOT,
) -> list[str]:
    """Validate the DXMT series schema and every referenced repository file."""

    errors: list[str] = []
    repo_root = repo_root.resolve()
    if document.get("schemaVersion") != 1:
        errors.append("schemaVersion must be 1")
    if document.get("seriesID") != EXPECTED_SERIES_ID:
        errors.append(f"seriesID must be {EXPECTED_SERIES_ID}")
    if document.get("stage") != "graphics-spike":
        errors.append("stage must be graphics-spike")
    if document.get("deployable") is not False:
        errors.append("DXMT graphics-spike patch series must not be deployable")

    source_lock_document: dict[str, Any] = {}
    source_lock = document.get("sourceLock")
    if not isinstance(source_lock, dict):
        errors.append("sourceLock must be an object")
    else:
        try:
            path = _repo_file(repo_root, source_lock.get("path"), "sourceLock.path")
            expected = source_lock.get("sha256")
            if not isinstance(expected, str) or not SHA256_RE.fullmatch(expected):
                errors.append("sourceLock.sha256 must be a lowercase SHA-256")
            elif sha256_file(path) != expected:
                errors.append("sourceLock checksum mismatch")
            source_lock_document = load_json(path)
            errors.extend(
                f"source lock: {error}"
                for error in validate_source_lock(source_lock_document)
            )
        except HarnessError as error:
            errors.append(str(error))

    component = document.get("component")
    if not isinstance(component, dict):
        errors.append("component must be an object")
    else:
        if component.get("name") != EXPECTED_COMPONENT:
            errors.append("component.name must be dxmt")
        base_commit = component.get("baseCommit")
        if not isinstance(base_commit, str) or not COMMIT_RE.fullmatch(base_commit):
            errors.append("component.baseCommit must be a Git commit")
        else:
            sources = source_lock_document.get("sources", {})
            if isinstance(sources, dict) and isinstance(sources.get(EXPECTED_COMPONENT), dict):
                locked = sources[EXPECTED_COMPONENT]
                # A DXMT base newer than the source lock is allowed only when the
                # series names it explicitly, from the same repository, so the
                # frozen fork-series locks that share the source lock stay unchanged.
                # The checkout stays at the locked commit and must also contain this one.
                base_source = component.get("baseSource")
                if base_commit == locked.get("commit"):
                    if base_source is not None:
                        errors.append("component.baseSource is only for a base newer than the source lock")
                elif not isinstance(base_source, dict):
                    errors.append("component.baseCommit differs from the source lock")
                else:
                    if base_source.get("commit") != base_commit:
                        errors.append("component.baseSource.commit must equal component.baseCommit")
                    if base_source.get("repository") != locked.get("repository"):
                        errors.append("component.baseSource.repository must match the source lock")
                    if not isinstance(base_source.get("ref"), str) or not base_source["ref"]:
                        errors.append("component.baseSource.ref must be non-empty")
        if "airCacheSalt" in component:
            salt = component["airCacheSalt"]
            if not isinstance(salt, dict) or set(salt) != {"revision", "airconvTreeSha256"}:
                errors.append("component.airCacheSalt must name revision and airconvTreeSha256")
            else:
                revision = salt["revision"]
                if not isinstance(revision, int) or isinstance(revision, bool) or not 1 <= revision <= 999:
                    errors.append("component.airCacheSalt.revision must be an integer in 1..999")
                if not isinstance(salt["airconvTreeSha256"], str) or not SHA256_RE.fullmatch(
                    salt["airconvTreeSha256"]
                ):
                    errors.append("component.airCacheSalt.airconvTreeSha256 must be a lowercase SHA-256")
        # Build DXMT's D3D12 and install it as the runtime's builtin d3d12.dll.
        if "enableD3D12" in component:
            if not isinstance(component["enableD3D12"], bool):
                errors.append("component.enableD3D12 must be a boolean")
            elif component["enableD3D12"] and (
                base_commit == "589adb780354b461645b29999cefaf533594ee99" and "baseSource" not in component
            ):
                errors.append("component.enableD3D12 needs a DXMT base with src/d3d12 (baseSource)")

        patches = component.get("patches")
        if not isinstance(patches, list) or not patches:
            errors.append("component.patches must be a non-empty array")
        else:
            patch_ids: set[str] = set()
            for index, patch in enumerate(patches):
                label = f"component.patches[{index}]"
                if not isinstance(patch, dict):
                    errors.append(f"{label} must be an object")
                    continue
                patch_id = patch.get("id")
                if not isinstance(patch_id, str) or not patch_id:
                    errors.append(f"{label}.id must be non-empty")
                elif patch_id in patch_ids:
                    errors.append(f"{label}.id is duplicated")
                else:
                    patch_ids.add(patch_id)
                if patch.get("order") != index + 1:
                    errors.append(f"{label}.order must be {index + 1}")
                try:
                    path = _repo_file(repo_root, patch.get("path"), f"{label}.path")
                    expected = patch.get("sha256")
                    if not isinstance(expected, str) or not SHA256_RE.fullmatch(expected):
                        errors.append(f"{label}.sha256 must be a lowercase SHA-256")
                    elif sha256_file(path) != expected:
                        errors.append(f"{label} checksum mismatch")
                except HarnessError as error:
                    errors.append(str(error))

    if document.get("buildContract") != EXPECTED_BUILD_CONTRACT:
        errors.append("buildContract does not match the public-Metal-API contract")
    requirements = document.get("promotionRequirements")
    if not isinstance(requirements, list) or not requirements:
        errors.append("promotionRequirements must be a non-empty array")
    return errors


def _read_regular_utf8(root: Path, relative: str) -> str:
    path = root / relative
    if path.is_symlink() or not path.is_file():
        raise HarnessError(f"materialized DXMT fix target is not a regular file: {relative}")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise HarnessError(f"cannot inspect materialized DXMT fix target {relative}: {error}") from error


def validate_public_api_fixes(root: Path) -> list[str]:
    """Return post-materialization errors for all required DXMT build fixes."""

    errors: list[str] = []
    try:
        cache = _read_regular_utf8(root, "src/winemetal/unix/cache.c")
        fixed_export = re.findall(
            r"(?m)^_WMTSetMetalShaderCachePath\(void \*obj\) \{",
            cache,
        )
        stale_export = re.findall(
            r"(?m)^WMTSetMetalShaderCachePath\(void \*obj\) \{",
            cache,
        )
        if len(fixed_export) != 2 or stale_export:
            errors.append(
                "public-API shader-cache stub must export the same underscored symbol "
                "as the private-API branch"
            )
    except HarnessError as error:
        errors.append(str(error))

    try:
        state = _read_regular_utf8(root, "src/d3d11/d3d11_state_object.cpp")
        fixed_branch = (
            "#ifdef DXMT_NO_PRIVATE_API\n"
            "      ERR(\"OutputMerger LogicOp is not supported\");\n"
            "#else\n"
        )
        stale_branch = (
            "#ifdef DXMT_NO_PRIVATE_API\n"
            "      ERR(\"OutputMerger LogicOp is not supported\");\n"
            "      continue;\n"
            "#else\n"
        )
        if state.count(fixed_branch) != 1 or stale_branch in state:
            errors.append(
                "DXMT_NO_PRIVATE_API LogicOp branch still contains invalid loop control flow"
            )
    except HarnessError as error:
        errors.append(str(error))

    try:
        consumer = _read_regular_utf8(root, "src/winemetal/unix/winemetal_unix.c")
        table = re.search(
            r"struct protonmac_macdrv_metal_bridge_v1\s*\{\s*"
            r"uint32_t abi_version;\s*uint32_t struct_size;\s*"
            r"NTSTATUS \(\*create_view\)\(void \*hwnd, void \*device, void \*\*view, void \*\*layer\);\s*"
            r"void \(\*release_view\)\(void \*view\);\s*\};",
            consumer,
        )
        required_fragments = (
            "#include <pthread.h>",
            "#define PROTONMAC_MACDRV_METAL_BRIDGE_V1 0x00010000u",
            'dlsym(RTLD_DEFAULT, "protonmac_macdrv_metal_bridge_v1")',
            "bridge->abi_version != PROTONMAC_MACDRV_METAL_BRIDGE_V1",
            "bridge->struct_size < sizeof(*bridge)",
            "!bridge->create_view || !bridge->release_view",
            "_Static_assert(sizeof(struct protonmac_macdrv_metal_bridge_v1) == 24",
        )
        if table is None or any(fragment not in consumer for fragment in required_fragments):
            errors.append(
                "DXMT winemetal consumer does not implement the exact versioned ProtonMac "
                "macdrv Metal bridge v1 ABI and validation contract"
            )
        state_fragments = (
            "enum protonmac_macdrv_bridge_state",
            "PROTONMAC_BRIDGE_ABSENT",
            "PROTONMAC_BRIDGE_INVALID",
            "PROTONMAC_BRIDGE_VALID",
            "static pthread_once_t protonmac_bridge_once = PTHREAD_ONCE_INIT;",
            "protonmac_bridge_state = PROTONMAC_BRIDGE_INVALID;",
            "protonmac_bridge_state = PROTONMAC_BRIDGE_VALID;",
            "pthread_once(&protonmac_bridge_once, protonmac_resolve_macdrv_metal_bridge);",
        )
        resolve_start = consumer.find("protonmac_resolve_macdrv_metal_bridge(void)")
        symbol_lookup = consumer.find(
            'dlsym(RTLD_DEFAULT, "protonmac_macdrv_metal_bridge_v1")',
            resolve_start,
        )
        invalid_state = consumer.find(
            "protonmac_bridge_state = PROTONMAC_BRIDGE_INVALID;", symbol_lookup
        )
        valid_state = consumer.find(
            "protonmac_bridge_state = PROTONMAC_BRIDGE_VALID;", invalid_state
        )
        once_call = consumer.find(
            "pthread_once(&protonmac_bridge_once, protonmac_resolve_macdrv_metal_bridge);",
            valid_state,
        )
        create_start = consumer.find("_CreateMetalViewFromHWND(void *obj)", once_call)
        create_get = consumer.find(
            "protonmac_get_macdrv_metal_bridge(&protonmac_bridge)", create_start
        )
        create_guard = consumer.find(
            "if (protonmac_state != PROTONMAC_BRIDGE_ABSENT) {", create_get
        )
        create_valid = consumer.find(
            "if (protonmac_state == PROTONMAC_BRIDGE_VALID)", create_guard
        )
        bridge_create = consumer.find("protonmac_bridge->create_view", create_valid)
        create_return = consumer.find("return STATUS_SUCCESS;", bridge_create)
        legacy_create = consumer.find("pfn_get_win_data", create_return)
        release_start = consumer.find("_ReleaseMetalView(void *obj)", legacy_create)
        release_get = consumer.find(
            "protonmac_get_macdrv_metal_bridge(&protonmac_bridge)", release_start
        )
        release_guard = consumer.find(
            "if (protonmac_state != PROTONMAC_BRIDGE_ABSENT) {", release_get
        )
        release_valid = consumer.find(
            "if (protonmac_state == PROTONMAC_BRIDGE_VALID)", release_guard
        )
        bridge_release = consumer.find("protonmac_bridge->release_view", release_valid)
        release_return = consumer.find("return STATUS_SUCCESS;", bridge_release)
        legacy_release = consumer.find(
            "pfn_macdrv_view_release_metal_view", release_return
        )
        ownership_ordered = (
            0
            <= resolve_start
            < symbol_lookup
            < invalid_state
            < valid_state
            < once_call
            < create_start
            < create_get
            < create_guard
            < create_valid
            < bridge_create
            < create_return
            < legacy_create
            < release_start
            < release_get
            < release_guard
            < release_valid
            < bridge_release
            < release_return
            < legacy_release
        )
        if not (
            all(fragment in consumer for fragment in state_fragments)
            and consumer.count(
                'dlsym(RTLD_DEFAULT, "protonmac_macdrv_metal_bridge_v1")'
            )
            == 1
            and consumer.count(
                "pthread_once(&protonmac_bridge_once, protonmac_resolve_macdrv_metal_bridge);"
            )
            == 1
            and consumer.count(
                "if (protonmac_state != PROTONMAC_BRIDGE_ABSENT) {"
            )
            == 2
            and consumer.count("if (protonmac_state == PROTONMAC_BRIDGE_VALID)")
            == 2
            and ownership_ordered
        ):
            errors.append(
                "DXMT must resolve the versioned ProtonMac bridge exactly once, preserve "
                "create/release ownership, and fail closed instead of entering the legacy "
                "raw-layout fallback when a provider is present but invalid"
            )
    except HarnessError as error:
        errors.append(str(error))

    try:
        consumer = _read_regular_utf8(root, "src/winemetal/unix/winemetal_unix.c")
        timing_start = consumer.find(
            '#define PROTONMAC_DXMT_FRAME_TIMES_ENV "PROTONMAC_DXMT_FRAME_TIMES_PATH"'
        )
        timing_end = consumer.find("\nvoid\nexecute_on_main", timing_start)
        timing_block = consumer[timing_start:timing_end] if timing_start >= 0 and timing_end > timing_start else ""
        required_timing_fragments = (
            "#define PROTONMAC_DXMT_FRAME_TIMES_MAX_BYTES (64ull * 1024ull * 1024ull)",
            "static pthread_once_t protonmac_frame_times_once = PTHREAD_ONCE_INIT;",
            "static pthread_mutex_t protonmac_frame_times_lock = PTHREAD_MUTEX_INITIALIZER;",
            "static atomic_int protonmac_frame_times_state = ATOMIC_VAR_INIT(PROTONMAC_FRAME_TIMES_UNKNOWN);",
            "getenv(PROTONMAC_DXMT_FRAME_TIMES_ENV)",
            "O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK",
            "!S_ISREG(status.st_mode)",
            "pthread_once(&protonmac_frame_times_once, protonmac_initialize_frame_times);",
            "return state == PROTONMAC_FRAME_TIMES_ENABLED;",
            "pthread_mutex_lock(&protonmac_frame_times_lock);",
            "presented_time <= 0.0",
            "presented_at_ns <= protonmac_last_presented_at_ns",
            "char record[128];",
            '"{\\"presentedAtNanoseconds\\":%" PRIu64 ",\\"frameTimeMs\\":%.6f}\\n"',
            "PROTONMAC_DXMT_FRAME_TIMES_MAX_BYTES - protonmac_frame_times_bytes",
            "write(protonmac_frame_times_fd, record, (size_t)length)",
            "protonmac_last_presented_at_ns = presented_at_ns;",
            "[drawable addPresentedHandler:^(id<MTLDrawable> presented_drawable)",
            "protonmac_record_presented_time([presented_drawable presentedTime]);",
        )
        initialize_start = timing_block.find("protonmac_initialize_frame_times(void)")
        enabled_start = timing_block.find("protonmac_frame_times_enabled(void)", initialize_start)
        record_start = timing_block.find("protonmac_record_presented_time", enabled_start)
        handler_start = timing_block.find("protonmac_instrument_presented_drawable", record_start)
        first_present_start = consumer.find("_MTLCommandBuffer_presentDrawable(void *obj)", timing_end)
        first_attach = consumer.find("protonmac_instrument_presented_drawable(drawable);", first_present_start)
        first_present = consumer.find("presentDrawable:drawable", first_attach)
        second_present_start = consumer.find(
            "_MTLCommandBuffer_presentDrawableAfterMinimumDuration(void *obj)", first_present
        )
        second_attach = consumer.find("protonmac_instrument_presented_drawable(drawable);", second_present_start)
        second_present = consumer.find("presentDrawable:drawable", second_attach)
        third_present_start = consumer.find("_MTL4CommandQueue_presentD3D12(void *obj)", second_present)
        if third_present_start >= 0:
            third_attach = consumer.find(
                "protonmac_instrument_presented_drawable(drawable);", third_present_start
            )
            third_present = consumer.find("[drawable present", third_attach)
            expected_drawable_attachments = 3
            mtl4_present_ordered = (
                second_present < third_present_start < third_attach < third_present
            )
        else:
            expected_drawable_attachments = 2
            mtl4_present_ordered = True
        # The four *_start offsets are relative to timing_block; the rest are offsets in the file.
        # (They used to be chained as one comparison, which only held while fewer than
        # initialize_start bytes preceded the block: DXMT 0084 adds an include above it.)
        public_present_ordered = (
            0
            <= timing_start
            < timing_end
            and 0
            <= initialize_start
            < enabled_start
            < record_start
            < handler_start
            and timing_end
            < first_present_start
            < first_attach
            < first_present
            < second_present_start
            < second_attach
            < second_present
            and mtl4_present_ordered
        )
        if not (
            timing_block
            and all(fragment in timing_block for fragment in required_timing_fragments)
            and consumer.count("getenv(PROTONMAC_DXMT_FRAME_TIMES_ENV)") == 1
            and consumer.count("[drawable addPresentedHandler:") == 1
            and consumer.count("protonmac_instrument_presented_drawable(drawable);")
            == expected_drawable_attachments
            and public_present_ordered
            and "fprintf(" not in timing_block
            and re.search(r"(?<!sn)printf\(", timing_block) is None
        ):
            errors.append(
                "DXMT frame-time evidence must remain default-off, thread-safe, bounded, "
                "credential-free JSONL and must sample only successful public-Metal "
                "MTLDrawable presented callbacks on both present paths"
            )
    except HarnessError as error:
        errors.append(str(error))

    try:
        meson = _read_regular_utf8(root, "meson.build")
        wrapper = _read_regular_utf8(root, "protonmac-metal-compile.sh")
        wrapper_path = root / "protonmac-metal-compile.sh"
        meson_fragments = (
            "protonmac_metal_compile = find_program('protonmac-metal-compile.sh')",
            "metalir_generator = generator(protonmac_metal_compile,",
            "arguments : [ '@OUTPUT@', '@INPUT@', meson.project_source_root(), '@EXTRA_ARGS@'],",
        )
        wrapper_fragments = (
            "exec /usr/bin/xcrun -sdk macosx metal -o \"$output\" -c",
            '"-ffile-prefix-map=$source_root=/protonmac/dxmt"',
            "-fdebug-compilation-dir=/protonmac/dxmt -greproducible",
        )
        # 0009 adds the input's own directory (under the prefix-mapped source
        # root) so stdin shaders can include their siblings; nothing else may
        # sit between -frecord-sources=no and the stdin input.
        stdin_tails = (
            '-frecord-sources=no "$@" -x metal - < "$input"',
            '-frecord-sources=no "-I$input_dir" "$@" -x metal - < "$input"',
        )
        if not (
            all(fragment in meson for fragment in meson_fragments)
            and all(fragment in wrapper for fragment in wrapper_fragments)
            and sum(wrapper.count(tail) for tail in stdin_tails) == 1
            and ("-I$input_dir" not in wrapper
                 or 'input_dir=$(cd "$(dirname "$input")" && pwd)' in wrapper)
            and wrapper.startswith("#!/bin/sh\nset -eu\n")
            and wrapper_path.stat().st_mode & 0o111 == 0o111
            and meson.count("metalir_generator = generator(protonmac_metal_compile,") == 1
            and wrapper.count("/usr/bin/xcrun -sdk macosx metal") == 1
            and wrapper.count("-x metal - < \"$input\"") == 1
        ):
            errors.append(
                "DXMT Metal AIR generation must use the locked stdin source identity, "
                "canonical source prefix and reproducible compiler arguments"
            )
    except (HarnessError, OSError) as error:
        errors.append(str(error))
    return errors


def airconv_tree_sha256(root: Path) -> str:
    """Digest of every path and file content below the materialized src/airconv."""

    base = root / AIRCONV_TREE
    if base.is_symlink() or not base.is_dir():
        raise HarnessError(f"materialized DXMT has no {AIRCONV_TREE} directory")
    entries: list[tuple[str, str]] = []
    for path in base.rglob("*"):
        if path.is_dir() and not path.is_symlink():
            continue
        payload = str(path.readlink()).encode("utf-8") if path.is_symlink() else path.read_bytes()
        entries.append((path.relative_to(root).as_posix(), hashlib.sha256(payload).hexdigest()))
    digest = hashlib.sha256()
    for relative, content in sorted(entries):
        digest.update(f"{relative}\0{content}\n".encode("utf-8"))
    return digest.hexdigest()


def validate_air_cache_salt(root: Path, salt: dict[str, Any]) -> list[str]:
    """The tree must carry 0072's salt at the locked revision for the locked airconv."""

    errors: list[str] = []
    try:
        header = _read_regular_utf8(root, AIR_CACHE_SALT_HEADER)
        revision_line = f"constexpr int kProtonMacAIRCacheRevision = {salt['revision']};"
        if header.count(revision_line) != 1 or header.count(AIR_CACHE_SALTED_VERSION) != 1:
            errors.append(
                f"DXMT AIR cache version must be salted with kProtonMacAIRCacheRevision = "
                f"{salt['revision']} (patch 0072)"
            )
        actual = airconv_tree_sha256(root)
        if actual != salt["airconvTreeSha256"]:
            errors.append(
                f"materialized {AIRCONV_TREE} is {actual}, not the tree AIR cache revision "
                f"{salt['revision']} was cut for; bump kProtonMacAIRCacheRevision in patch 0072 "
                "and record the new revision and digest in component.airCacheSalt"
            )
    except HarnessError as error:
        errors.append(str(error))
    return errors


def materialize_dxmt(
    lock_path: Path,
    source: Path,
    output: Path,
    repo_root: Path = ROOT,
) -> dict[str, Any]:
    """Publish one deterministic patched DXMT tree without changing its source."""

    repo_root = repo_root.resolve()
    lock_path = lock_path.expanduser().resolve()
    try:
        lock_bytes = lock_path.read_bytes()
        document = json.loads(lock_bytes)
    except (OSError, json.JSONDecodeError) as error:
        raise HarnessError(f"cannot read DXMT patch series lock {lock_path}: {error}") from error
    if not isinstance(document, dict):
        raise HarnessError("DXMT patch series lock must contain a JSON object")
    errors = validate_dxmt_patch_series(document, repo_root)
    if errors:
        raise HarnessError("invalid DXMT patch series lock: " + "; ".join(errors))
    lock_sha256 = hashlib.sha256(lock_bytes).hexdigest()

    source_lock_path = _repo_file(
        repo_root,
        document["sourceLock"]["path"],
        "sourceLock.path",
    )
    source_lock_bytes = source_lock_path.read_bytes()
    if hashlib.sha256(source_lock_bytes).hexdigest() != document["sourceLock"]["sha256"]:
        raise HarnessError("source lock changed after DXMT series validation")
    try:
        source_lock = json.loads(source_lock_bytes)
    except json.JSONDecodeError as error:
        raise HarnessError(f"source lock is invalid JSON: {error}") from error

    component = document["component"]
    patch_bytes: dict[str, bytes] = {}
    for patch in component["patches"]:
        path = _repo_file(repo_root, patch["path"], "locked DXMT patch")
        payload = path.read_bytes()
        if hashlib.sha256(payload).hexdigest() != patch["sha256"]:
            raise HarnessError(f"locked DXMT patch changed after validation: {patch['path']}")
        patch_bytes[patch["path"]] = payload

    source = source.expanduser().resolve()
    checkout = inspect_source_checkout(source_lock, EXPECTED_COMPONENT, source)
    if not checkout["ok"]:
        raise HarnessError(
            "invalid dxmt source checkout: " + "; ".join(checkout["errors"])
        )

    output = output.expanduser().resolve()
    live_root = (Path.home() / "Library/Application Support/ProtonMac/Runtimes").resolve()
    if _is_at_or_below(output, live_root):
        raise HarnessError("refusing to materialize DXMT below the live runtime root")
    if _is_at_or_below(output, source):
        raise HarnessError("refusing DXMT output inside the source checkout")
    if output.exists() or output.is_symlink():
        raise HarnessError(f"refusing to overwrite DXMT output: {output}")
    if not output.parent.is_dir():
        raise HarnessError(f"DXMT output parent must already exist: {output.parent}")

    required_paths = source_lock["sources"][EXPECTED_COMPONENT]["requiredPaths"]
    with tempfile.TemporaryDirectory(prefix=f".{output.name}.", dir=output.parent) as temporary:
        temporary_root = Path(temporary)
        temporary_root.chmod(0o700)
        published = temporary_root / "published"
        published.mkdir(mode=0o700)
        dxmt_root = published / EXPECTED_COMPONENT
        _verify_required_paths_in_locked_tree(source, component["baseCommit"], required_paths)
        _archive_checkout(source, dxmt_root, component["baseCommit"])
        _reject_unsafe_symlinks(dxmt_root)
        _verify_required_paths_in_archive(dxmt_root, required_paths)

        snapshots = temporary_root / "locked-inputs"
        snapshots.mkdir(mode=0o700)
        applied: list[dict[str, Any]] = []
        for index, patch in enumerate(component["patches"]):
            patch_path = snapshots / f"dxmt-{index + 1:04d}.patch"
            patch_path.write_bytes(patch_bytes[patch["path"]])
            patch_path.chmod(0o600)
            arguments = [
                "/usr/bin/git",
                "apply",
                "--no-index",
                "--check",
                "--whitespace=error-all",
                str(patch_path),
            ]
            check = _run(arguments, cwd=dxmt_root)
            if check.returncode != 0:
                raise HarnessError(
                    f"DXMT patch check failed for {patch['id']}: {check.stderr.strip()}"
                )
            arguments.remove("--check")
            apply = _run(arguments, cwd=dxmt_root)
            if apply.returncode != 0:
                raise HarnessError(
                    f"DXMT patch failed for {patch['id']}: {apply.stderr.strip()}"
                )
            applied.append(
                {
                    "id": patch["id"],
                    "order": patch["order"],
                    "path": patch["path"],
                    "sha256": patch["sha256"],
                }
            )

        _reject_unsafe_symlinks(dxmt_root)
        fix_errors = validate_public_api_fixes(dxmt_root)
        if fix_errors:
            raise HarnessError("materialized DXMT public-API fix validation failed: " + "; ".join(fix_errors))
        if "airCacheSalt" in component:
            salt_errors = validate_air_cache_salt(dxmt_root, component["airCacheSalt"])
            if salt_errors:
                raise HarnessError("materialized DXMT AIR cache salt validation failed: " + "; ".join(salt_errors))
        _normalize_tree_modes(dxmt_root)
        tree_sha256, tree_entry_count = _tree_manifest(dxmt_root)
        evidence = {
            "schemaVersion": 1,
            "kind": "protonmac-dxmt-patch-series",
            "seriesID": document["seriesID"],
            "stage": document["stage"],
            "deployable": False,
            "patchSeriesLockSha256": lock_sha256,
            "sourceLockSha256": document["sourceLock"]["sha256"],
            "buildContract": document["buildContract"],
            "component": {
                "name": EXPECTED_COMPONENT,
                "baseCommit": component["baseCommit"],
                "patches": applied,
                **({"airCacheSalt": component["airCacheSalt"]} if "airCacheSalt" in component else {}),
                "treeSha256": tree_sha256,
                "treeEntryCount": tree_entry_count,
            },
        }
        evidence_path = published / "AppliedDXMTPatchSeries.json"
        evidence_path.write_text(
            json.dumps(evidence, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        published.chmod(0o755)
        evidence_path.chmod(0o644)
        _publish_exclusive(published, output)
    return evidence


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Materialize checksum-locked DXMT public-API build fixes."
    )
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    parser.add_argument("--source", type=Path, required=True, help="clean locked DXMT checkout")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        evidence = materialize_dxmt(args.lock, args.source, args.output)
        print(json.dumps(evidence, indent=2, sort_keys=True))
        return 0
    except HarnessError as error:
        parser.error(str(error))


if __name__ == "__main__":
    raise SystemExit(main())
