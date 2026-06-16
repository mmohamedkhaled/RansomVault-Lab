"""The RVLT container format: pack/unpack encrypted blobs.

Layout::

    MAGIC[4] | VERSION[1] | payload...

VERSION 1 (symmetric)::

    salt[16] | nonce[12] | ciphertext + GCM tag

VERSION 2 (hybrid)::

    nonce[12] | wkey_len[2] | wrapped_key[N] | ciphertext + GCM tag
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from . import constants as C


@dataclass
class Container:
    """Parsed view of an RVLT blob."""

    version: int
    salt: bytes = b""
    nonce: bytes = b""
    wrapped_key: bytes = b""
    ciphertext: bytes = b""


def pack_symmetric(salt: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """Pack a symmetric (v1) blob."""
    return C.MAGIC + bytes([C.VERSION_SYMMETRIC]) + salt + nonce + ciphertext


def pack_hybrid(nonce: bytes, wrapped_key: bytes, ciphertext: bytes) -> bytes:
    """Pack a hybrid (v2) blob."""
    header = C.MAGIC + bytes([C.VERSION_HYBRID]) + nonce
    header += struct.pack(">H", len(wrapped_key)) + wrapped_key
    return header + ciphertext


def unpack(blob: bytes) -> Container:
    """Unpack an RVLT blob, auto-detecting the format version.

    Raises ValueError if the magic header or version is invalid.
    """
    if blob[: len(C.MAGIC)] != C.MAGIC:
        raise ValueError("Not a RansomVault encrypted file (bad magic header)")

    offset = len(C.MAGIC)
    version = blob[offset]
    offset += 1

    if version == C.VERSION_SYMMETRIC:
        salt = blob[offset : offset + C.SALT_SIZE]
        offset += C.SALT_SIZE
        nonce = blob[offset : offset + C.NONCE_SIZE]
        offset += C.NONCE_SIZE
        ciphertext = blob[offset:]
        return Container(
            version=version, salt=salt, nonce=nonce, ciphertext=ciphertext
        )

    if version == C.VERSION_HYBRID:
        nonce = blob[offset : offset + C.NONCE_SIZE]
        offset += C.NONCE_SIZE
        wlen = struct.unpack(">H", blob[offset : offset + C.WRAP_LEN_SIZE])[0]
        offset += C.WRAP_LEN_SIZE
        wrapped_key = blob[offset : offset + wlen]
        offset += wlen
        ciphertext = blob[offset:]
        return Container(
            version=version, nonce=nonce, wrapped_key=wrapped_key, ciphertext=ciphertext
        )

    raise ValueError(f"Unknown format version {version}")
