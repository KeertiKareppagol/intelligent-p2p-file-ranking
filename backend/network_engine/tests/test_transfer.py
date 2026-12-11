"""Unit and integration tests for Phase 4 (Direct TCP Transfer) and Phase 5 (Integrity Verification)."""

import hashlib
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from network_engine.integrity import sha256_file
from network_engine.protocol import CHUNK_SIZE
from network_engine.transfer import (
    PeerClient,
    PeerServer,
    SecurityError,
    TransferResult,
    resolve_safe_path,
    sanitize_filename,
)


class PathSecurityTests(unittest.TestCase):
    def test_sanitize_filename_valid(self):
        self.assertEqual(sanitize_filename("document.pdf"), "document.pdf")
        self.assertEqual(sanitize_filename("my file (1).tar.gz"), "my file (1).tar.gz")

    def test_sanitize_filename_rejects_traversal_and_separators(self):
        with self.assertRaises(SecurityError):
            sanitize_filename("../secret.txt")
        with self.assertRaises(SecurityError):
            sanitize_filename("..\\secret.txt")
        with self.assertRaises(SecurityError):
            sanitize_filename("/")
        with self.assertRaises(SecurityError):
            sanitize_filename("..")
        with self.assertRaises(SecurityError):
            sanitize_filename("foo/bar.txt")
        with self.assertRaises(SecurityError):
            sanitize_filename("foo\\bar.txt")
        with self.assertRaises(SecurityError):
            sanitize_filename("file\x00.txt")

    def test_resolve_safe_path_guarantees_base_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            resolved = resolve_safe_path(base, "sample.txt")
            self.assertEqual(resolved, base / "sample.txt")

            with self.assertRaises(SecurityError):
                resolve_safe_path(base, "../outside.txt")


class DirectTransferTests(unittest.TestCase):
    def setUp(self):
        self.server_dir = tempfile.TemporaryDirectory()
        self.client_dir = tempfile.TemporaryDirectory()

        self.server_path = Path(self.server_dir.name)
        self.client_path = Path(self.client_dir.name)

        self.server = PeerServer(
            host="127.0.0.1",
            port=0,
            storage_dir=self.server_path,
        )
        self.port = self.server.start()
        self.client = PeerClient(download_dir=self.client_path, timeout=5.0)

    def tearDown(self):
        self.server.stop()
        self.server_dir.cleanup()
        self.client_dir.cleanup()

    def test_successful_transfer_small_file(self):
        # Create source file
        content = b"P2P direct network engine transfer test data."
        file_path = self.server_path / "small.txt"
        file_path.write_bytes(content)
        expected_sha = hashlib.sha256(content).hexdigest()

        result = self.client.download_file(
            peer_host="127.0.0.1",
            peer_port=self.port,
            file_id="f-small",
            file_name="small.txt",
            expected_sha256=expected_sha,
        )

        self.assertTrue(result.success)
        self.assertEqual(result.bytes_transferred, len(content))
        self.assertEqual(result.actual_sha256, expected_sha)
        self.assertIsNotNone(result.destination_path)
        dest = Path(result.destination_path)
        self.assertTrue(dest.is_file())
        self.assertEqual(dest.read_bytes(), content)

    def test_successful_transfer_empty_file(self):
        empty_path = self.server_path / "empty.txt"
        empty_path.write_bytes(b"")
        expected_sha = hashlib.sha256(b"").hexdigest()

        result = self.client.download_file(
            peer_host="127.0.0.1",
            peer_port=self.port,
            file_id="f-empty",
            file_name="empty.txt",
            expected_sha256=expected_sha,
        )

        self.assertTrue(result.success)
        self.assertEqual(result.bytes_transferred, 0)
        self.assertEqual(result.actual_sha256, expected_sha)
        dest = Path(result.destination_path)
        self.assertTrue(dest.is_file())
        self.assertEqual(dest.stat().st_size, 0)

    def test_successful_transfer_large_file_spanning_multiple_chunks(self):
        # Generate 250 KB file (crosses multiple 64 KB chunks)
        large_content = bytes((i * 31) % 256 for i in range(250 * 1024))
        large_path = self.server_path / "large.bin"
        large_path.write_bytes(large_content)
        expected_sha = hashlib.sha256(large_content).hexdigest()

        progress_records = []

        def on_progress(bytes_received, total):
            progress_records.append((bytes_received, total))

        result = self.client.download_file(
            peer_host="127.0.0.1",
            peer_port=self.port,
            file_id="f-large",
            file_name="large.bin",
            expected_sha256=expected_sha,
            progress_callback=on_progress,
        )

        self.assertTrue(result.success)
        self.assertEqual(result.bytes_transferred, len(large_content))
        self.assertEqual(result.actual_sha256, expected_sha)
        dest = Path(result.destination_path)
        self.assertTrue(dest.is_file())
        self.assertEqual(dest.read_bytes(), large_content)
        self.assertGreater(len(progress_records), 1)
        self.assertEqual(progress_records[-1][0], len(large_content))

    def test_registered_file_lookup(self):
        external_content = b"Registered file external content"
        ext_path = self.server_path / "external_registered.dat"
        ext_path.write_bytes(external_content)
        sha = hashlib.sha256(external_content).hexdigest()

        self.server.register_file("custom-id-99", ext_path, sha)

        result = self.client.download_file(
            peer_host="127.0.0.1",
            peer_port=self.port,
            file_id="custom-id-99",
            file_name="retrieved.dat",
            expected_sha256=sha,
        )

        self.assertTrue(result.success)
        self.assertEqual(result.bytes_transferred, len(external_content))

    def test_missing_file_rejected_by_peer(self):
        result = self.client.download_file(
            peer_host="127.0.0.1",
            peer_port=self.port,
            file_id="f-missing",
            file_name="does_not_exist.bin",
        )

        self.assertFalse(result.success)
        self.assertIn("rejected", result.error_message.lower())

    def test_checksum_mismatch_corrupted_file_rejected_and_cleaned(self):
        content = b"Legitimate file content"
        file_path = self.server_path / "valid.txt"
        file_path.write_bytes(content)

        # Deliberately falsify expected checksum
        bogus_sha = "0" * 64

        result = self.client.download_file(
            peer_host="127.0.0.1",
            peer_port=self.port,
            file_id="f-corrupt",
            file_name="valid.txt",
            expected_sha256=bogus_sha,
        )

        self.assertFalse(result.success)
        self.assertIn("mismatch", result.error_message.lower())

        # Verify no file (or partial file) is left in download directory
        downloaded_files = list(self.client_path.glob("*"))
        self.assertEqual(len(downloaded_files), 0)

    def test_connection_refused_unavailable_peer(self):
        # Pick an unused port where no server is running
        free_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        free_sock.bind(("127.0.0.1", 0))
        unused_port = free_sock.getsockname()[1]
        free_sock.close()

        result = self.client.download_file(
            peer_host="127.0.0.1",
            peer_port=unused_port,
            file_id="f-fail",
            file_name="file.txt",
        )

        self.assertFalse(result.success)
        self.assertIn("aborted", result.error_message.lower())

    def test_concurrent_transfers_from_single_peer(self):
        # Setup 5 different files on server
        filenames = [f"multi_{i}.bin" for i in range(5)]
        hashes = {}
        for name in filenames:
            data = os.urandom(100 * 1024)  # 100 KB each
            p = self.server_path / name
            p.write_bytes(data)
            hashes[name] = hashlib.sha256(data).hexdigest()

        results = {}

        def download_worker(name):
            client = PeerClient(download_dir=self.client_path / f"client_{name}")
            res = client.download_file(
                peer_host="127.0.0.1",
                peer_port=self.port,
                file_id=f"id-{name}",
                file_name=name,
                expected_sha256=hashes[name],
            )
            results[name] = res

        threads = [
            threading.Thread(target=download_worker, args=(name,))
            for name in filenames
        ]

        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(results), 5)
        for name in filenames:
            self.assertTrue(results[name].success, f"Transfer failed for {name}: {results[name].error_message}")
            self.assertEqual(results[name].actual_sha256, hashes[name])


if __name__ == "__main__":
    unittest.main()
