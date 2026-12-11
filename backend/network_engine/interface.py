"""E1 Integration Interface for PeerRank.

Provides clean, standardized contracts for E1 (Computer Networks) to interact
seamlessly with:
- E4 (Data Structures & Ranking Engine): E1 provides candidate peers holding a file;
  E4 ranks and selects the best candidate.
- E3 (Database & Transfer History): E1 reports detailed transfer outcomes for
  persistent audit logs and history records.
- E2 (Operating Systems & Monitoring): E1 triggers transfer start/finish events so
  E2 can monitor active concurrent connections and resource loads.
"""

from __future__ import annotations

import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable

from network_engine.discovery import DiscoveryEngine, PeerRecord
from network_engine.transfer import PeerClient, PeerServer, TransferResult


class E1NetworkInterface:
    """High-level facade connecting E1's discovery and transfer engines to PeerRank."""

    def __init__(
        self,
        peer_id: str,
        host: str = "127.0.0.1",
        port: int = 0,
        peer_name: str = "",
        storage_dir: str | Path = "shared_files",
        download_dir: str | Path = "downloads",
        discovery_registry: DiscoveryEngine | None = None,
    ) -> None:
        self.peer_id = peer_id
        self.host = host
        self.requested_port = port
        self.peer_name = peer_name or peer_id
        self.storage_dir = Path(storage_dir).resolve()
        self.download_dir = Path(download_dir).resolve()

        # Shared discovery registry or local instance
        self.discovery = discovery_registry if discovery_registry is not None else DiscoveryEngine()

        # Direct TCP server and client
        self.server = PeerServer(
            host=self.host,
            port=self.requested_port,
            storage_dir=self.storage_dir,
        )
        self.client = PeerClient(download_dir=self.download_dir)
        self.bound_port: int = 0

    def start(self) -> int:
        """Start the peer's TCP server and register into discovery."""
        self.bound_port = self.server.start()
        self.discovery.register_peer(
            peer_id=self.peer_id,
            host=self.host,
            port=self.bound_port,
            peer_name=self.peer_name,
        )
        return self.bound_port

    def stop(self) -> None:
        """Mark peer offline and terminate server."""
        self.discovery.mark_offline(self.peer_id)
        self.server.stop()

    # ==========================================
    # FR2: PEER FILE PUBLISHING
    # ==========================================

    def publish_file(
        self,
        file_id: str,
        file_path: str | Path,
        sha256: str,
    ) -> dict[str, Any]:
        """Publish a local file so other peers can discover and download it (FR2)."""
        path = Path(file_path).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"Cannot publish non-existent file: {path}")

        file_size = path.stat().st_size
        file_name = path.name

        # Register internally in TCP server
        self.server.register_file(file_id, path, sha256)

        # Announce in discovery registry
        announced = self.discovery.announce_file(
            peer_id=self.peer_id,
            file_id=file_id,
            file_name=file_name,
            file_size=file_size,
            sha256=sha256,
        )
        return announced.to_dict()

    # ==========================================
    # FR3: PEER DISCOVERY (Provides inputs to E4)
    # ==========================================

    def search_candidates(self, file_name: str) -> list[dict[str, Any]]:
        """Search for online peers holding the requested file (FR3).

        Returns a list of candidate peer metadata dictionaries ready for E4
        to evaluate and rank.
        """
        candidates = self.discovery.search_file(file_name, exact_match=False)
        # Exclude self from candidate peers if desirable, but preserve for testing
        return candidates

    # ==========================================
    # FR6 & FR8: DIRECT TRANSFER & INTEGRITY
    # ==========================================

    def transfer_from_peer(
        self,
        candidate_peer: dict[str, Any],
        progress_callback: Callable[[int, int], None] | None = None,
    ) -> dict[str, Any]:
        """Download file directly from the selected peer and verify SHA-256 (FR6 & FR8).

        Returns a dictionary suitable for passing to E3 (history) and E2 (monitoring).
        """
        target_host = candidate_peer["host"]
        target_port = candidate_peer["port"]
        file_id = candidate_peer["file_id"]
        file_name = candidate_peer["file_name"]
        expected_sha = candidate_peer.get("sha256", "")

        result: TransferResult = self.client.download_file(
            peer_host=target_host,
            peer_port=target_port,
            file_id=file_id,
            file_name=file_name,
            expected_sha256=expected_sha,
            progress_callback=progress_callback,
        )

        # Standardized payload for E3 (history record) and E4 (failover evaluation)
        return {
            "success": result.success,
            "source_peer_id": candidate_peer.get("peer_id", ""),
            "requester_peer_id": self.peer_id,
            "file_id": result.file_id,
            "file_name": result.file_name,
            "bytes_transferred": result.bytes_transferred,
            "expected_sha256": result.expected_sha256,
            "actual_sha256": result.actual_sha256,
            "destination_path": result.destination_path,
            "elapsed_seconds": result.elapsed_seconds,
            "error_message": result.error_message,
            "should_failover": not result.success,  # Signal for E4 to trigger FR7 switch
            "timestamp": time.time(),
        }
