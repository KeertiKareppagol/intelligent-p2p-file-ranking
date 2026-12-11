"""Unit tests for Phase 8: E1 Integration Interface."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from network_engine.discovery import DiscoveryEngine
from network_engine.interface import E1NetworkInterface


class InterfaceIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

        self.storage_a = self.base / "storage_a"
        self.storage_a.mkdir()
        self.downloads_a = self.base / "downloads_a"
        self.downloads_a.mkdir()

        self.storage_b = self.base / "storage_b"
        self.storage_b.mkdir()
        self.downloads_b = self.base / "downloads_b"
        self.downloads_b.mkdir()

        self.registry = DiscoveryEngine()

        self.peer_a = E1NetworkInterface(
            peer_id="node-alpha",
            host="127.0.0.1",
            storage_dir=self.storage_a,
            download_dir=self.downloads_a,
            discovery_registry=self.registry,
        )
        self.peer_b = E1NetworkInterface(
            peer_id="node-beta",
            host="127.0.0.1",
            storage_dir=self.storage_b,
            download_dir=self.downloads_b,
            discovery_registry=self.registry,
        )

        self.peer_a.start()
        self.peer_b.start()

    def tearDown(self):
        self.peer_a.stop()
        self.peer_b.stop()
        self.tmp.cleanup()

    def test_full_interface_workflow(self):
        # 1. Peer A publishes file
        sample_file = self.storage_a / "lecture_slides.pdf"
        sample_data = b"%PDF-1.4 Mock lecture slides data"
        sample_file.write_bytes(sample_data)
        sample_sha = hashlib.sha256(sample_data).hexdigest()

        pub_result = self.peer_a.publish_file("f-100", sample_file, sample_sha)
        self.assertEqual(pub_result["file_name"], "lecture_slides.pdf")

        # 2. Peer B searches candidates (provides candidate list to E4)
        candidates = self.peer_b.search_candidates("lecture_slides.pdf")
        self.assertEqual(len(candidates), 1)
        selected_candidate = candidates[0]
        self.assertEqual(selected_candidate["peer_id"], "node-alpha")

        # 3. Peer B executes transfer (provides transfer result to E3 and E2)
        transfer_outcome = self.peer_b.transfer_from_peer(selected_candidate)
        self.assertTrue(transfer_outcome["success"])
        self.assertFalse(transfer_outcome["should_failover"])
        self.assertEqual(transfer_outcome["source_peer_id"], "node-alpha")
        self.assertEqual(transfer_outcome["requester_peer_id"], "node-beta")
        self.assertEqual(transfer_outcome["bytes_transferred"], len(sample_data))
        self.assertEqual(transfer_outcome["actual_sha256"], sample_sha)

        # 4. Verify downloaded file
        saved_file = Path(transfer_outcome["destination_path"])
        self.assertTrue(saved_file.is_file())
        self.assertEqual(saved_file.read_bytes(), sample_data)


if __name__ == "__main__":
    unittest.main()
