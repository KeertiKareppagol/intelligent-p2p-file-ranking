"""Unit tests for streaming SHA-256."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from network_engine.integrity import (
    HASH_CHUNK_SIZE,
    IntegrityError,
    checksums_match,
    sha256_file,
    sha256_stream,
)


class _ChunkStream:
    """Yields a fixed sequence of chunks, including an empty final read."""

    def __init__(self, chunks):
        self._chunks = list(chunks)
        self._index = 0

    def read(self, size):
        if self._index >= len(self._chunks):
            return b""

        chunk = self._chunks[self._index]
        self._index += 1
        return chunk


class Sha256StreamTests(unittest.TestCase):
    def test_known_nist_vector_for_abc(self):
        digest = sha256_stream(_ChunkStream([b"abc"]))

        self.assertEqual(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )

    def test_empty_stream_matches_sha256_of_empty_input(self):
        self.assertEqual(
            sha256_stream(_ChunkStream([])),
            hashlib.sha256(b"").hexdigest(),
        )

    def test_split_chunks_match_one_shot_hash(self):
        payload = b"abcdefghijklmnopqrstuvwxyz" * 100
        pieces = [payload[:3], payload[3:10], payload[10:64], payload[64:]]

        streamed = sha256_stream(_ChunkStream(pieces), chunk_size=8)
        expected = hashlib.sha256(payload).hexdigest()

        self.assertEqual(streamed, expected)

    def test_non_bytes_chunk_is_rejected(self):
        with self.assertRaises(IntegrityError):
            sha256_stream(_ChunkStream(["abc"]))

    def test_zero_chunk_size_is_rejected(self):
        with self.assertRaises(IntegrityError):
            sha256_stream(_ChunkStream([b"abc"]), chunk_size=0)


class Sha256FileTests(unittest.TestCase):
    def test_file_hash_matches_stdlib_and_reads_in_chunks(self):
        contents = bytes((index * 17) % 256 for index in range(HASH_CHUNK_SIZE + 100))

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.bin"
            path.write_bytes(contents)

            class CountingFile:
                def __init__(self, raw):
                    self._raw = raw
                    self.reads = []

                def read(self, size):
                    self.reads.append(size)
                    return self._raw.read(size)

            with path.open("rb") as raw:
                counting = CountingFile(raw)
                streamed = sha256_stream(counting, HASH_CHUNK_SIZE)

            self.assertEqual(sha256_file(path), hashlib.sha256(contents).hexdigest())
            self.assertEqual(streamed, hashlib.sha256(contents).hexdigest())
            self.assertGreater(len(counting.reads), 1)
            self.assertTrue(all(size == HASH_CHUNK_SIZE for size in counting.reads))

    def test_empty_file_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.bin"
            path.write_bytes(b"")

            self.assertEqual(
                sha256_file(path),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            )

    def test_missing_file_is_rejected(self):
        with self.assertRaises(IntegrityError):
            sha256_file(Path(tempfile.gettempdir()) / "e1-missing-file.bin")


class ChecksumCompareTests(unittest.TestCase):
    def test_matching_hashes_ignore_case_and_whitespace(self):
        digest = hashlib.sha256(b"peer").hexdigest()

        self.assertTrue(checksums_match(digest.upper(), f"  {digest}  "))

    def test_different_hashes_do_not_match(self):
        left = hashlib.sha256(b"one").hexdigest()
        right = hashlib.sha256(b"two").hexdigest()

        self.assertFalse(checksums_match(left, right))

    def test_short_or_non_hex_checksum_is_rejected(self):
        valid = hashlib.sha256(b"one").hexdigest()

        with self.assertRaises(IntegrityError):
            checksums_match(valid, "abcd")

        with self.assertRaises(IntegrityError):
            checksums_match(valid, "z" * 64)


if __name__ == "__main__":
    unittest.main()
