#!/usr/bin/env python3
"""Shared retained-LC_UUID normalization for reproducible ARM64 Mach-O files."""

from __future__ import annotations

import hashlib
import os
import re
import struct
import subprocess
from pathlib import Path
from typing import Any

from _harness import HarnessError, sha256_file

THIN_ARM64_MAGIC = b"\xcf\xfa\xed\xfe"
LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
UUID_NORMALIZATION = "sha256-zero-uuid-and-code-signature-v1"


def _macho_uuid_layout(path: Path) -> tuple[bytes, int, int, int]:
    payload = path.read_bytes()
    if len(payload) < 32 or payload[:4] != THIN_ARM64_MAGIC:
        raise HarnessError(f"UUID normalization requires a thin ARM64 Mach-O: {path}")
    command_count, command_bytes = struct.unpack_from("<II", payload, 16)
    command_offset = 32
    command_limit = command_offset + command_bytes
    if command_limit > len(payload):
        raise HarnessError(f"Mach-O load commands exceed file bounds: {path}")
    uuid_offsets: list[int] = []
    signatures: list[tuple[int, int]] = []
    for _ in range(command_count):
        if command_offset + 8 > command_limit:
            raise HarnessError(f"truncated Mach-O load command: {path}")
        command, command_size = struct.unpack_from("<II", payload, command_offset)
        if command_size < 8 or command_offset + command_size > command_limit:
            raise HarnessError(f"invalid Mach-O load command size: {path}")
        if command == LC_UUID:
            if command_size != 24:
                raise HarnessError(f"invalid LC_UUID size: {path}")
            uuid_offsets.append(command_offset + 8)
        elif command == LC_CODE_SIGNATURE:
            if command_size != 16:
                raise HarnessError(f"invalid LC_CODE_SIGNATURE size: {path}")
            data_offset, data_size = struct.unpack_from("<II", payload, command_offset + 8)
            if data_offset + data_size > len(payload) or data_size == 0:
                raise HarnessError(f"invalid Mach-O code-signature range: {path}")
            signatures.append((data_offset, data_size))
        command_offset += command_size
    if command_offset != command_limit or len(uuid_offsets) != 1 or len(signatures) != 1:
        raise HarnessError(f"Mach-O must contain one UUID and one code signature: {path}")
    return payload, uuid_offsets[0], signatures[0][0], signatures[0][1]


def _format_uuid(value: bytes) -> str:
    hex_value = value.hex().upper()
    return "-".join(
        (
            hex_value[0:8],
            hex_value[8:12],
            hex_value[12:16],
            hex_value[16:20],
            hex_value[20:32],
        )
    )


def _ad_hoc_sign(path: Path) -> dict[str, Any]:
    for command in (
        ["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", str(path)],
        ["/usr/bin/codesign", "--verify", "--strict", "--verbose=4", str(path)],
    ):
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()
            raise HarnessError(f"Mach-O ad-hoc signing command failed: {detail}")
    details = subprocess.run(
        ["/usr/bin/codesign", "-d", "--verbose=4", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    description = details.stderr or details.stdout
    if details.returncode != 0 or "Signature=adhoc" not in description:
        raise HarnessError(f"Mach-O does not carry an ad-hoc signature: {path}")
    cdhash_match = re.search(r"^CDHash=([0-9a-f]+)$", description, re.MULTILINE)
    if not cdhash_match:
        raise HarnessError(f"cannot read Mach-O CDHash: {path}")
    return {"kind": "adhoc", "timestamp": False, "cdhash": cdhash_match.group(1)}


def _normalize_reproducible_uuid(path: Path) -> dict[str, Any]:
    """Replace the linker's path-sensitive UUID with a content-derived UUID."""

    # Apple's linker signature can reserve a much larger region than a later
    # codesign invocation. Canonicalize that layout first so the digest is
    # defined over the same bytes and LC_CODE_SIGNATURE range that validation
    # sees in the final artifact.
    _ad_hoc_sign(path)
    payload, uuid_offset, signature_offset, signature_size = _macho_uuid_layout(path)
    original_uuid = payload[uuid_offset : uuid_offset + 16]
    digest_input = bytearray(payload)
    digest_input[uuid_offset : uuid_offset + 16] = b"\0" * 16
    digest_input[signature_offset : signature_offset + signature_size] = b"\0" * signature_size
    normalized_uuid = bytearray(hashlib.sha256(digest_input).digest()[:16])
    normalized_uuid[6] = (normalized_uuid[6] & 0x0F) | 0x50
    normalized_uuid[8] = (normalized_uuid[8] & 0x3F) | 0x80
    mutable = bytearray(payload)
    mutable[uuid_offset : uuid_offset + 16] = normalized_uuid
    with path.open("r+b") as stream:
        stream.seek(0)
        stream.write(mutable)
        stream.truncate()
        stream.flush()
        os.fsync(stream.fileno())
    signature = _ad_hoc_sign(path)
    final_payload, final_uuid_offset, _, _ = _macho_uuid_layout(path)
    if final_payload[final_uuid_offset : final_uuid_offset + 16] != normalized_uuid:
        raise HarnessError(f"code signing changed the normalized UUID: {path}")
    return {
        "algorithm": UUID_NORMALIZATION,
        "originalUUID": _format_uuid(original_uuid),
        "normalizedUUID": _format_uuid(bytes(normalized_uuid)),
        "postNormalizationSha256": sha256_file(path),
        "signature": signature,
    }
