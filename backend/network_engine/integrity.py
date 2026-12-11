"""Streaming SHA-256 for E1 file integrity.

The digest is updated one chunk at a time. The whole file is never loaded
into memory. Comparison uses a constant-time check so two hashes of the
same length do not leak their difference through timing.
"""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path

HASH_CHUNK_SIZE = 64 * 1024
SHA256_HEX_LENGTH = 64


class IntegrityError(ValueError):
    """A hash input or a checksum string is not usable."""


def sha256_stream(stream, chunk_size: int = HASH_CHUNK_SIZE) -> str:
    """Return the lowercase SHA-256 hex digest of a binary stream.

    `stream` must provide `read(size) -> bytes`. Reading stops at EOF,
    which is an empty `read` result.
    """
    if chunk_size <= 0:
        raise IntegrityError("Chunk size must be greater than zero.")

    digest = hashlib.sha256()

    while True:
        chunk = stream.read(chunk_size)

        if chunk is None:
            raise IntegrityError("Stream read returned no bytes object.")

        if not isinstance(chunk, (bytes, bytearray)):
            raise IntegrityError("Stream must yield bytes.")

        if not chunk:
            break

        digest.update(chunk)

    return digest.hexdigest()


def sha256_file(path, chunk_size: int = HASH_CHUNK_SIZE) -> str:
    """Hash a file on disk in fixed-size reads."""
    file_path = Path(path)

    if not file_path.is_file():
        raise IntegrityError(f"File not found: {file_path}")

    with file_path.open("rb") as source:
        return sha256_stream(source, chunk_size)


def checksums_match(expected: str, actual: str) -> bool:
    """Return True only when both values are the same SHA-256 hex digest."""
    expected_hash = _normalize_checksum(expected)
    actual_hash = _normalize_checksum(actual)
    return hmac.compare_digest(expected_hash, actual_hash)


def _normalize_checksum(value: str) -> str:
    if not isinstance(value, str):
        raise IntegrityError("Checksum must be a hex string.")

    normalized = value.strip().lower()

    if len(normalized) != SHA256_HEX_LENGTH:
        raise IntegrityError("SHA-256 checksum must be 64 hex characters.")

    try:
        bytes.fromhex(normalized)
    except ValueError as error:
        raise IntegrityError("SHA-256 checksum contains non-hex characters.") from error

    return normalized
