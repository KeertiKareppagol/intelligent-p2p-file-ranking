"""Phase 6: Independent Testing Suite for E1 Peer Discovery and Transfer Scenarios.

Validates end-to-end P2P operations between two peers on localhost, covering:
- Two peers on localhost
- Successful file transfer
- Empty files
- Large files
- Duplicate filenames
- Missing files
- Unavailable peers
- Connection interruption
- Corrupted files
- Invalid requests
- Concurrent connections
- Checksum mismatch
"""

import hashlib
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from network_engine.discovery import DiscoveryEngine
from network_engine.integrity import sha256_file
from network_engine.protocol import CHUNK_SIZE, encode_control_message
from network_engine.transfer import PeerClient, PeerServer, TransferResult


class E1EndToEndScenariosTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)

        # Peer A storage & downloads
        self.peer_a_storage = self.base / "peer_a_storage"
        self.peer_a_storage.mkdir()
        self.peer_a_downloads = self.base / "peer_a_downloads"
        self.peer_a_downloads.mkdir()

        # Peer B storage & downloads
        self.peer_b_storage = self.base / "peer_b_storage"
        self.peer_b_storage.mkdir()
        self.peer_b_downloads = self.base / "peer_b_downloads"
        self.peer_b_downloads.mkdir()

        # Shared discovery registry
        self.discovery = DiscoveryEngine(stale_timeout_seconds=10.0)

        # Peer A server
        self.server_a = PeerServer(host="127.0.0.1", port=0, storage_dir=self.peer_a_storage)
        self.port_a = self.server_a.start()
        self.discovery.register_peer("peer-a", "127.0.0.1", self.port_a, "LabPC-A")

        # Peer B server
        self.server_b = PeerServer(host="127.0.0.1", port=0, storage_dir=self.peer_b_storage)
        self.port_b = self.server_b.start()
        self.discovery.register_peer("peer-b", "127.0.0.1", self.port_b, "LabPC-B")

        # Clients for both peers
        self.client_a = PeerClient(download_dir=self.peer_a_downloads, timeout=5.0)
        self.client_b = PeerClient(download_dir=self.peer_b_downloads, timeout=5.0)

    def tearDown(self):
        self.server_a.stop()
        self.server_b.stop()
        self.tmp_dir.cleanup()

    def test_scenario_1_two_peers_discovery_and_successful_transfer(self):
        # Peer A publishes a document
        content = b"Computer Networks E1 Lab Assignment Solutions"
        doc_path = self.peer_a_storage / "cn_solutions.txt"
        doc_path.write_bytes(content)
        file_sha = hashlib.sha256(content).hexdigest()

        self.discovery.announce_file("peer-a", "f-cn-1", "cn_solutions.txt", len(content), file_sha)

        # Peer B searches for the document (FR3)
        matches = self.discovery.search_file("cn_solutions.txt", exact_match=True)
        self.assertEqual(len(matches), 1)
        target = matches[0]
        self.assertEqual(target["peer_id"], "peer-a")
        self.assertEqual(target["port"], self.port_a)

        # Peer B fetches file directly from Peer A (FR6 & FR8)
        result = self.client_b.download_file(
            peer_host=target["host"],
            peer_port=target["port"],
            file_id=target["file_id"],
            file_name=target["file_name"],
            expected_sha256=target["sha256"],
        )

        self.assertTrue(result.success)
        self.assertEqual(result.bytes_transferred, len(content))
        self.assertEqual(result.actual_sha256, file_sha)
        downloaded = Path(result.destination_path)
        self.assertTrue(downloaded.is_file())
        self.assertEqual(downloaded.read_bytes(), content)

    def test_scenario_2_empty_file_transfer(self):
        empty_path = self.peer_a_storage / "empty.log"
        empty_path.write_bytes(b"")
        empty_sha = hashlib.sha256(b"").hexdigest()

        self.discovery.announce_file("peer-a", "f-empty", "empty.log", 0, empty_sha)

        matches = self.discovery.search_file("empty.log", exact_match=True)
        self.assertEqual(len(matches), 1)

        result = self.client_b.download_file(
            peer_host=matches[0]["host"],
            peer_port=matches[0]["port"],
            file_id="f-empty",
            file_name="empty.log",
            expected_sha256=empty_sha,
        )

        self.assertTrue(result.success)
        self.assertEqual(result.bytes_transferred, 0)
        self.assertEqual(result.actual_sha256, empty_sha)

    def test_scenario_3_large_file_streaming_multi_chunk(self):
        # 300 KB file (exceeds multiple 64 KB chunks)
        large_data = os.urandom(300 * 1024)
        file_path = self.peer_a_storage / "large_archive.iso"
        file_path.write_bytes(large_data)
        file_sha = hashlib.sha256(large_data).hexdigest()

        self.discovery.announce_file("peer-a", "f-large", "large_archive.iso", len(large_data), file_sha)

        matches = self.discovery.search_file("large_archive.iso")
        self.assertEqual(len(matches), 1)

        result = self.client_b.download_file(
            peer_host=matches[0]["host"],
            peer_port=matches[0]["port"],
            file_id="f-large",
            file_name="large_archive.iso",
            expected_sha256=file_sha,
        )

        self.assertTrue(result.success)
        self.assertEqual(result.bytes_transferred, len(large_data))
        self.assertEqual(result.actual_sha256, file_sha)
        self.assertEqual(Path(result.destination_path).stat().st_size, len(large_data))

    def test_scenario_4_duplicate_filenames_across_peers(self):
        # Both Peer A and Peer B publish a file with name "dataset.csv"
        data_a = b"Dataset from Peer A"
        (self.peer_a_storage / "dataset.csv").write_bytes(data_a)
        sha_a = hashlib.sha256(data_a).hexdigest()
        self.discovery.announce_file("peer-a", "f-a-data", "dataset.csv", len(data_a), sha_a)

        data_b = b"Dataset from Peer B (newer version)"
        (self.peer_b_storage / "dataset.csv").write_bytes(data_b)
        sha_b = hashlib.sha256(data_b).hexdigest()
        self.discovery.announce_file("peer-b", "f-b-data", "dataset.csv", len(data_b), sha_b)

        # Search returns BOTH online holders
        matches = self.discovery.search_file("dataset.csv", exact_match=True)
        self.assertEqual(len(matches), 2)
        peer_ids = {m["peer_id"] for m in matches}
        self.assertEqual(peer_ids, {"peer-a", "peer-b"})

        # Client A chooses to download Peer B's version
        target_b = next(m for m in matches if m["peer_id"] == "peer-b")
        res = self.client_a.download_file(
            peer_host=target_b["host"],
            peer_port=target_b["port"],
            file_id=target_b["file_id"],
            file_name=target_b["file_name"],
            expected_sha256=target_b["sha256"],
        )
        self.assertTrue(res.success)
        self.assertEqual(Path(res.destination_path).read_bytes(), data_b)

    def test_scenario_5_missing_file_handling(self):
        # Client B requests a file that Peer A does not have
        res = self.client_b.download_file(
            peer_host="127.0.0.1",
            peer_port=self.port_a,
            file_id="non-existent-id",
            file_name="missing_document.pdf",
        )
        self.assertFalse(res.success)
        self.assertIn("rejected", res.error_message.lower())

    def test_scenario_6_unavailable_peer_handling(self):
        # Stop Peer A's server
        self.server_a.stop()
        self.discovery.mark_offline("peer-a")

        # Search excludes offline Peer A
        matches = self.discovery.search_file("anything.txt")
        self.assertEqual(len(matches), 0)

        # Direct download attempt gracefully fails with error
        res = self.client_b.download_file(
            peer_host="127.0.0.1",
            peer_port=self.port_a,
            file_id="f1",
            file_name="file.txt",
        )
        self.assertFalse(res.success)
        self.assertIn("aborted", res.error_message.lower())

    def test_scenario_7_connection_interruption_and_part_file_cleanup(self):
        # Create a mock server that terminates connection mid-stream
        interrupted_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        interrupted_sock.bind(("127.0.0.1", 0))
        interrupted_port = interrupted_sock.getsockname()[1]
        interrupted_sock.listen(1)

        def mock_server_thread():
            conn, _ = interrupted_sock.accept()
            try:
                # Read request frame
                conn.recv(1024)
                # Send file-data-start claiming 100 KB
                fake_sha = "f" * 64
                frame = encode_control_message({
                    "type": "file-data-start",
                    "file_id": "f-cut",
                    "file_name": "partial.bin",
                    "file_size": 100 * 1024,
                    "sha256": fake_sha,
                })
                conn.sendall(frame)
                # Send only 10 KB then abruptly close
                conn.sendall(b"x" * (10 * 1024))
                conn.close()
            except Exception:
                pass

        server_t = threading.Thread(target=mock_server_thread, daemon=True)
        server_t.start()

        res = self.client_b.download_file(
            peer_host="127.0.0.1",
            peer_port=interrupted_port,
            file_id="f-cut",
            file_name="partial.bin",
            expected_sha256="f" * 64,
        )

        self.assertFalse(res.success)
        self.assertIn("aborted", res.error_message.lower())

        # Crucial check: verify that any temporary .part files have been deleted
        part_files = list(self.peer_b_downloads.glob("*.part*"))
        self.assertEqual(len(part_files), 0, "Partial download file was not cleaned up!")

        interrupted_sock.close()

    def test_scenario_8_corrupted_file_and_checksum_mismatch(self):
        # Setup file with content
        content = b"Sensitive exam questions"
        fpath = self.peer_a_storage / "exam.pdf"
        fpath.write_bytes(content)

        # Peer B expects an altered/different checksum
        mismatched_sha = hashlib.sha256(b"Tampered content").hexdigest()

        res = self.client_b.download_file(
            peer_host="127.0.0.1",
            peer_port=self.port_a,
            file_id="f-exam",
            file_name="exam.pdf",
            expected_sha256=mismatched_sha,
        )

        self.assertFalse(res.success)
        self.assertIn("mismatch", res.error_message.lower())

        # Ensure no corrupted file persists in downloads
        all_downloads = list(self.peer_b_downloads.glob("*"))
        self.assertEqual(len(all_downloads), 0)

    def test_scenario_9_invalid_requests_handled_safely(self):
        # Send raw invalid data to peer server
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect(("127.0.0.1", self.port_a))
        # Send invalid control frame
        sock.sendall(b"\x00\x00\x00\x05GARBAGE")
        sock.close()

        # Verify server is still completely responsive to valid requests
        content = b"Health check"
        (self.peer_a_storage / "check.txt").write_bytes(content)
        sha = hashlib.sha256(content).hexdigest()

        res = self.client_b.download_file(
            peer_host="127.0.0.1",
            peer_port=self.port_a,
            file_id="f-check",
            file_name="check.txt",
            expected_sha256=sha,
        )
        self.assertTrue(res.success)

    def test_scenario_10_concurrent_connections_from_multiple_peers(self):
        # Create 10 files on Peer A
        files = {}
        for i in range(10):
            fname = f"multi_test_{i}.bin"
            data = os.urandom(50 * 1024)  # 50 KB each
            (self.peer_a_storage / fname).write_bytes(data)
            sha = hashlib.sha256(data).hexdigest()
            files[fname] = sha
            self.discovery.announce_file("peer-a", f"f-{i}", fname, len(data), sha)

        results = {}

        def download_task(idx, fname, sha):
            c_dir = self.peer_b_downloads / f"worker_{idx}"
            client = PeerClient(download_dir=c_dir, timeout=10.0)
            res = client.download_file(
                peer_host="127.0.0.1",
                peer_port=self.port_a,
                file_id=f"f-{idx}",
                file_name=fname,
                expected_sha256=sha,
            )
            results[fname] = res

        threads = []
        for i, (fname, sha) in enumerate(files.items()):
            t = threading.Thread(target=download_task, args=(i, fname, sha))
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        self.assertEqual(len(results), 10)
        for fname in files:
            self.assertTrue(results[fname].success, f"Transfer for {fname} failed: {results[fname].error_message}")
            self.assertEqual(results[fname].actual_sha256, files[fname])


if __name__ == "__main__":
    unittest.main()
