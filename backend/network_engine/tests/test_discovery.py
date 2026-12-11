"""Unit tests for Phase 3: Peer Discovery and File Publishing (FR2 and FR3)."""

import threading
import time
import unittest

from network_engine.discovery import (
    AnnouncedFile,
    DiscoveryEngine,
    DiscoveryError,
    PeerRecord,
)
from network_engine.protocol import (
    ControlMessageBuffer,
    decode_control_message,
    encode_control_message,
)


class PeerRegistrationTests(unittest.TestCase):
    def setUp(self):
        self.engine = DiscoveryEngine(stale_timeout_seconds=5.0)

    def test_register_peer_success(self):
        record = self.engine.register_peer("peer-1", "127.0.0.1", 6001, "Node A")
        self.assertEqual(record.peer_id, "peer-1")
        self.assertEqual(record.host, "127.0.0.1")
        self.assertEqual(record.port, 6001)
        self.assertEqual(record.peer_name, "Node A")
        self.assertTrue(record.is_online)

        fetched = self.engine.get_peer("peer-1")
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched.peer_id, "peer-1")

    def test_register_peer_invalid_inputs(self):
        with self.assertRaises(DiscoveryError):
            self.engine.register_peer("", "127.0.0.1", 6001)
        with self.assertRaises(DiscoveryError):
            self.engine.register_peer("p1", "", 6001)
        with self.assertRaises(DiscoveryError):
            self.engine.register_peer("p1", "127.0.0.1", 0)
        with self.assertRaises(DiscoveryError):
            self.engine.register_peer("p1", "127.0.0.1", 70000)

    def test_unregister_peer_removes_peer_and_files(self):
        self.engine.register_peer("peer-1", "127.0.0.1", 6001)
        self.engine.announce_file("peer-1", "f-1", "doc.pdf", 100, "a" * 64)

        self.assertTrue(self.engine.unregister_peer("peer-1"))
        self.assertIsNone(self.engine.get_peer("peer-1"))
        self.assertEqual(len(self.engine.get_peer_files("peer-1")), 0)
        self.assertEqual(len(self.engine.search_file("doc.pdf")), 0)

    def test_mark_offline_keeps_catalog_but_hides_from_online(self):
        self.engine.register_peer("peer-1", "127.0.0.1", 6001)
        self.assertTrue(self.engine.mark_offline("peer-1"))

        peer = self.engine.get_peer("peer-1")
        self.assertFalse(peer.is_online)
        self.assertEqual(len(self.engine.get_online_peers()), 0)


class FileAnnouncementAndSearchTests(unittest.TestCase):
    def setUp(self):
        self.engine = DiscoveryEngine(stale_timeout_seconds=5.0)
        self.engine.register_peer("peer-1", "192.168.1.10", 7001, "LabPC-1")
        self.engine.register_peer("peer-2", "192.168.1.11", 7002, "LabPC-2")
        self.engine.register_peer("peer-3", "192.168.1.12", 7003, "LabPC-3")

    def test_fr2_announce_single_file(self):
        rec = self.engine.announce_file(
            peer_id="peer-1",
            file_id="file-101",
            file_name="assignment.pdf",
            file_size=2048,
            sha256="b" * 64,
        )
        self.assertEqual(rec.file_name, "assignment.pdf")
        self.assertEqual(rec.file_size, 2048)

        files = self.engine.get_peer_files("peer-1")
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].file_id, "file-101")

    def test_fr2_announce_batch_files(self):
        batch = [
            {"file_id": "f1", "file_name": "data1.csv", "file_size": 100, "sha256": "1" * 64},
            {"file_id": "f2", "file_name": "data2.csv", "file_size": 200, "sha256": "2" * 64},
        ]
        res = self.engine.announce_files("peer-2", batch)
        self.assertEqual(len(res), 2)
        self.assertEqual(len(self.engine.get_peer_files("peer-2")), 2)

    def test_fr3_search_finds_single_holder(self):
        self.engine.announce_file("peer-1", "f1", "lecture_notes.pdf", 5000, "c" * 64)
        results = self.engine.search_file("lecture_notes.pdf", exact_match=True)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["peer_id"], "peer-1")
        self.assertEqual(results[0]["host"], "192.168.1.10")
        self.assertEqual(results[0]["port"], 7001)
        self.assertEqual(results[0]["file_name"], "lecture_notes.pdf")

    def test_fr3_search_duplicate_filenames_across_multiple_peers(self):
        # 3 online peers share the same file name (FR3 / AC-F3 requirement)
        self.engine.announce_file("peer-1", "f1", "shared_dataset.zip", 10240, "d" * 64)
        self.engine.announce_file("peer-2", "f2", "shared_dataset.zip", 10240, "d" * 64)
        self.engine.announce_file("peer-3", "f3", "shared_dataset.zip", 10240, "d" * 64)

        results = self.engine.search_file("shared_dataset.zip", exact_match=True)
        self.assertEqual(len(results), 3)

        found_peers = {r["peer_id"] for r in results}
        self.assertEqual(found_peers, {"peer-1", "peer-2", "peer-3"})

    def test_fr3_search_excludes_offline_peers(self):
        self.engine.announce_file("peer-1", "f1", "research.pdf", 4000, "e" * 64)
        self.engine.announce_file("peer-2", "f2", "research.pdf", 4000, "e" * 64)

        # Mark peer-2 offline
        self.engine.mark_offline("peer-2")

        # Only peer-1 should appear in search results
        results = self.engine.search_file("research.pdf", exact_match=True)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["peer_id"], "peer-1")

    def test_fr3_search_not_available_when_no_peer_holds_file(self):
        results = self.engine.search_file("non_existent_file.iso")
        self.assertEqual(len(results), 0)

        # Control message representation
        msg = {"type": "search", "file_name": "non_existent_file.iso"}
        resp = self.engine.handle_protocol_message(msg)
        self.assertFalse(resp["found"])
        self.assertEqual(resp["status"], "not available")
        self.assertEqual(resp["results"], [])

    def test_search_case_insensitive_and_partial_match(self):
        self.engine.announce_file("peer-1", "f1", "MyCourseSyllabus_2026.PDF", 300, "f" * 64)

        # Case-insensitive substring
        results = self.engine.search_file("syllabus", exact_match=False)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["file_name"], "MyCourseSyllabus_2026.PDF")


class StalePeerDetectionTests(unittest.TestCase):
    def test_detect_stale_peers_and_mark_offline(self):
        engine = DiscoveryEngine(stale_timeout_seconds=0.1)
        engine.register_peer("p-stale", "10.0.0.1", 8000)
        engine.announce_file("p-stale", "f1", "stale_doc.txt", 50, "9" * 64)

        # Initially online
        self.assertEqual(len(engine.search_file("stale_doc.txt")), 1)

        # Wait past stale timeout
        time.sleep(0.15)
        stale = engine.check_stale_peers()

        self.assertIn("p-stale", stale)
        peer = engine.get_peer("p-stale")
        self.assertFalse(peer.is_online)

        # Search should now return no results (peer is offline)
        self.assertEqual(len(engine.search_file("stale_doc.txt")), 0)

    def test_heartbeat_revives_stale_peer(self):
        engine = DiscoveryEngine(stale_timeout_seconds=0.1)
        engine.register_peer("p-revive", "10.0.0.2", 8001)
        engine.announce_file("p-revive", "f1", "revive.txt", 50, "8" * 64)

        time.sleep(0.15)
        engine.check_stale_peers()
        self.assertFalse(engine.get_peer("p-revive").is_online)

        # Send heartbeat
        engine.update_heartbeat("p-revive")
        self.assertTrue(engine.get_peer("p-revive").is_online)
        self.assertEqual(len(engine.search_file("revive.txt")), 1)


class ProtocolMessageHandlingTests(unittest.TestCase):
    def setUp(self):
        self.engine = DiscoveryEngine()

    def test_handle_register_message(self):
        msg = {
            "type": "register",
            "peer_id": "node-10",
            "host": "10.0.0.5",
            "port": 9000,
            "peer_name": "Node 10",
        }
        resp = self.engine.handle_protocol_message(msg)
        self.assertEqual(resp["type"], "search-result")
        self.assertEqual(resp["status"], "registered")
        self.assertEqual(resp["peer"]["peer_id"], "node-10")

    def test_handle_announce_message(self):
        self.engine.register_peer("node-10", "10.0.0.5", 9000)
        msg = {
            "type": "announce",
            "peer_id": "node-10",
            "file_id": "f-10",
            "file_name": "project.zip",
            "file_size": 1024,
            "sha256": "0" * 64,
        }
        resp = self.engine.handle_protocol_message(msg)
        self.assertEqual(resp["type"], "search-result")
        self.assertEqual(resp["status"], "announced")
        self.assertEqual(resp["file"]["file_name"], "project.zip")

    def test_handle_search_message_available(self):
        self.engine.register_peer("node-10", "10.0.0.5", 9000)
        self.engine.announce_file("node-10", "f-10", "project.zip", 1024, "0" * 64)

        msg = {"type": "search", "file_name": "project.zip", "exact": True}
        resp = self.engine.handle_protocol_message(msg)
        self.assertEqual(resp["type"], "search-result")
        self.assertTrue(resp["found"])
        self.assertEqual(resp["status"], "available")
        self.assertEqual(len(resp["results"]), 1)
        self.assertEqual(resp["results"][0]["peer_id"], "node-10")

    def test_end_to_end_framed_exchange(self):
        self.engine.register_peer("peer-x", "127.0.0.1", 5555)
        self.engine.announce_file("peer-x", "fx", "diagram.png", 2048, "a" * 64)

        search_msg = {"type": "search", "file_name": "diagram.png"}
        framed_bytes = encode_control_message(search_msg)

        buffer = ControlMessageBuffer()
        parsed = buffer.feed(framed_bytes)
        self.assertEqual(len(parsed), 1)

        result_msg = self.engine.handle_protocol_message(parsed[0])
        response_bytes = encode_control_message(result_msg)

        received_back = decode_control_message(response_bytes)
        self.assertEqual(received_back["type"], "search-result")
        self.assertTrue(received_back["found"])
        self.assertEqual(received_back["results"][0]["file_name"], "diagram.png")


class ConcurrencyTests(unittest.TestCase):
    def test_concurrent_announcements_and_searches(self):
        engine = DiscoveryEngine()
        for i in range(10):
            engine.register_peer(f"peer-{i}", "127.0.0.1", 7000 + i)

        errors = []

        def worker_announce(peer_id, count):
            try:
                for j in range(count):
                    engine.announce_file(
                        peer_id=peer_id,
                        file_id=f"{peer_id}-f{j}",
                        file_name=f"file_{j}.dat",
                        file_size=100 + j,
                        sha256="7" * 64,
                    )
            except Exception as e:
                errors.append(e)

        def worker_search(query, count):
            try:
                for _ in range(count):
                    engine.search_file(query)
            except Exception as e:
                errors.append(e)

        threads = []
        for i in range(10):
            threads.append(threading.Thread(target=worker_announce, args=(f"peer-{i}", 20)))
            threads.append(threading.Thread(target=worker_search, args=("file_5.dat", 20)))

        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(errors), 0)
        # All 10 peers announced file_5.dat
        matches = engine.search_file("file_5.dat", exact_match=True)
        self.assertEqual(len(matches), 10)


if __name__ == "__main__":
    unittest.main()
