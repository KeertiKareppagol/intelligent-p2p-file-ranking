"""Peer discovery and file announcement for E1 Computer Networks.

Implements FR2 (peer file publishing) and FR3 (peer discovery and search).
Manages peer registration, file cataloging, online state tracking,
stale peer detection, and query dispatch using E1 protocol control messages.
"""

from __future__ import annotations

import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from network_engine.integrity import checksums_match
from network_engine.protocol import ProtocolError


@dataclass
class PeerRecord:
    """Record of an active or known peer in the P2P network."""

    peer_id: str
    host: str
    port: int
    peer_name: str = ""
    is_online: bool = True
    last_seen: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        """Convert peer record to a serializable dictionary."""
        return {
            "peer_id": self.peer_id,
            "host": self.host,
            "port": self.port,
            "peer_name": self.peer_name,
            "is_online": self.is_online,
            "last_seen": self.last_seen,
        }


@dataclass
class AnnouncedFile:
    """Metadata for a file published by a peer."""

    file_id: str
    file_name: str
    file_size: int
    sha256: str
    peer_id: str
    announced_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        """Convert announced file to a serializable dictionary."""
        return {
            "file_id": self.file_id,
            "file_name": self.file_name,
            "file_size": self.file_size,
            "sha256": self.sha256,
            "peer_id": self.peer_id,
            "announced_at": self.announced_at,
        }


class DiscoveryError(ValueError):
    """Raised when peer discovery or announcement operations fail."""


class DiscoveryEngine:
    """In-memory peer discovery and file publication registry for E1.

    Thread-safe registry maintaining active peers and their published files.
    Allows peers to publish shared files (FR2), search for holders of a file (FR3),
    track peer availability, and evict stale peers.
    """

    def __init__(self, stale_timeout_seconds: float = 30.0) -> None:
        self.stale_timeout_seconds = stale_timeout_seconds
        self._lock = threading.RLock()
        # peer_id -> PeerRecord
        self._peers: dict[str, PeerRecord] = {}
        # (peer_id, file_id) -> AnnouncedFile
        self._files: dict[tuple[str, str], AnnouncedFile] = {}

    def register_peer(
        self,
        peer_id: str,
        host: str,
        port: int,
        peer_name: str = "",
    ) -> PeerRecord:
        """Register a peer or mark an existing peer as online with updated address."""
        if not peer_id or not isinstance(peer_id, str):
            raise DiscoveryError("peer_id must be a non-empty string.")
        if not host or not isinstance(host, str):
            raise DiscoveryError("host must be a non-empty string.")
        if not isinstance(port, int) or not (1 <= port <= 65535):
            raise DiscoveryError(f"port must be an integer between 1 and 65535; got {port}.")

        with self._lock:
            record = PeerRecord(
                peer_id=peer_id.strip(),
                host=host.strip(),
                port=port,
                peer_name=peer_name.strip() if peer_name else peer_id.strip(),
                is_online=True,
                last_seen=time.time(),
            )
            self._peers[record.peer_id] = record
            return record

    def update_heartbeat(self, peer_id: str) -> bool:
        """Update last_seen timestamp and ensure peer is marked online."""
        with self._lock:
            peer = self._peers.get(peer_id)
            if not peer:
                return False
            peer.last_seen = time.time()
            peer.is_online = True
            return True

    def mark_offline(self, peer_id: str) -> bool:
        """Mark a peer as offline without removing its announced files catalog."""
        with self._lock:
            peer = self._peers.get(peer_id)
            if not peer:
                return False
            peer.is_online = False
            return True

    def unregister_peer(self, peer_id: str) -> bool:
        """Remove a peer and all its announced files completely."""
        with self._lock:
            if peer_id not in self._peers:
                return False
            del self._peers[peer_id]
            # Remove all files announced by this peer
            keys_to_remove = [k for k in self._files if k[0] == peer_id]
            for key in keys_to_remove:
                del self._files[key]
            return True

    def get_peer(self, peer_id: str) -> PeerRecord | None:
        """Retrieve a copy of peer record if known."""
        with self._lock:
            peer = self._peers.get(peer_id)
            if not peer:
                return None
            return PeerRecord(**asdict(peer))

    def get_online_peers(self) -> list[PeerRecord]:
        """Return a list of all currently online peers."""
        with self._lock:
            return [
                PeerRecord(**asdict(peer))
                for peer in self._peers.values()
                if peer.is_online
            ]

    def announce_file(
        self,
        peer_id: str,
        file_id: str,
        file_name: str,
        file_size: int,
        sha256: str,
    ) -> AnnouncedFile:
        """Publish a shared file from a peer (FR2).

        Automatically marks the peer as online and updates its heartbeat.
        """
        if not peer_id or not isinstance(peer_id, str):
            raise DiscoveryError("peer_id must be a non-empty string.")
        if not file_id or not isinstance(file_id, str):
            raise DiscoveryError("file_id must be a non-empty string.")
        if not file_name or not isinstance(file_name, str):
            raise DiscoveryError("file_name must be a non-empty string.")
        if not isinstance(file_size, int) or file_size < 0:
            raise DiscoveryError(f"file_size must be a non-negative integer; got {file_size}.")
        if not sha256 or not isinstance(sha256, str) or len(sha256.strip()) != 64:
            raise DiscoveryError("sha256 must be a 64-character hex string.")

        with self._lock:
            peer = self._peers.get(peer_id)
            if not peer:
                raise DiscoveryError(f"Peer '{peer_id}' must be registered before announcing files.")

            peer.last_seen = time.time()
            peer.is_online = True

            record = AnnouncedFile(
                file_id=file_id.strip(),
                file_name=file_name.strip(),
                file_size=file_size,
                sha256=sha256.strip().lower(),
                peer_id=peer_id.strip(),
                announced_at=time.time(),
            )
            self._files[(peer_id, file_id)] = record
            return record

    def announce_files(self, peer_id: str, file_list: list[dict[str, Any]]) -> list[AnnouncedFile]:
        """Batch publish multiple files for a peer."""
        if not isinstance(file_list, list):
            raise DiscoveryError("file_list must be a list of file dictionaries.")

        results: list[AnnouncedFile] = []
        with self._lock:
            for item in file_list:
                if not isinstance(item, dict):
                    raise DiscoveryError("Each file item must be a dictionary.")
                res = self.announce_file(
                    peer_id=peer_id,
                    file_id=item.get("file_id", ""),
                    file_name=item.get("file_name", ""),
                    file_size=item.get("file_size", 0),
                    sha256=item.get("sha256", ""),
                )
                results.append(res)
        return results

    def remove_announced_file(self, peer_id: str, file_id: str) -> bool:
        """Remove a single announced file from a peer."""
        with self._lock:
            key = (peer_id, file_id)
            if key in self._files:
                del self._files[key]
                return True
            return False

    def get_peer_files(self, peer_id: str) -> list[AnnouncedFile]:
        """Return all files announced by a specific peer."""
        with self._lock:
            return [
                AnnouncedFile(**asdict(f))
                for (p_id, _), f in self._files.items()
                if p_id == peer_id
            ]

    def search_file(
        self,
        file_name: str,
        exact_match: bool = False,
    ) -> list[dict[str, Any]]:
        """Search for online peers holding the requested file (FR3).

        Only files held by currently ONLINE peers are returned.
        Handles duplicate filenames across multiple peers and identical
        or differing file IDs.

        Returns a list of match dictionaries containing peer network addresses
        and file metadata.
        """
        if not file_name or not isinstance(file_name, str):
            return []

        target = file_name.strip().lower()
        matches: list[dict[str, Any]] = []

        with self._lock:
            # Check online status of peers
            for (p_id, _), file_rec in self._files.items():
                peer = self._peers.get(p_id)
                if not peer or not peer.is_online:
                    # Skip files held by offline peers (FR3 / AC-F3)
                    continue

                curr_name = file_rec.file_name.lower()
                is_match = (curr_name == target) if exact_match else (target in curr_name)

                if is_match:
                    matches.append({
                        "peer_id": peer.peer_id,
                        "peer_name": peer.peer_name,
                        "host": peer.host,
                        "port": peer.port,
                        "file_id": file_rec.file_id,
                        "file_name": file_rec.file_name,
                        "file_size": file_rec.file_size,
                        "sha256": file_rec.sha256,
                        "last_seen": peer.last_seen,
                    })

        return matches

    def check_stale_peers(self, custom_timeout: float | None = None) -> list[str]:
        """Detect peers whose last_seen exceeded timeout and mark them offline.

        Returns list of peer IDs marked offline during this check.
        """
        timeout = custom_timeout if custom_timeout is not None else self.stale_timeout_seconds
        now = time.time()
        stale_peers: list[str] = []

        with self._lock:
            for peer in self._peers.values():
                if peer.is_online and (now - peer.last_seen > timeout):
                    peer.is_online = False
                    stale_peers.append(peer.peer_id)

        return stale_peers

    def handle_protocol_message(self, message: dict[str, Any]) -> dict[str, Any]:
        """Process an E1 protocol control message and return an appropriate response.

        Handles 'register', 'announce', and 'search' messages defined in protocol.py.
        """
        if not isinstance(message, dict):
            return {"type": "error", "error": "Message must be a dictionary"}

        msg_type = message.get("type")

        if msg_type == "register":
            peer_id = message.get("peer_id")
            host = message.get("host")
            port = message.get("port")
            peer_name = message.get("peer_name", "")
            try:
                rec = self.register_peer(peer_id, host, port, peer_name)
                return {
                    "type": "search-result",
                    "status": "registered",
                    "peer": rec.to_dict(),
                }
            except DiscoveryError as exc:
                return {"type": "error", "error": str(exc)}

        elif msg_type == "announce":
            peer_id = message.get("peer_id")
            # Support single file announcement or batch
            try:
                if "files" in message and isinstance(message["files"], list):
                    published = self.announce_files(peer_id, message["files"])
                    return {
                        "type": "search-result",
                        "status": "announced",
                        "count": len(published),
                    }
                else:
                    file_id = message.get("file_id")
                    file_name = message.get("file_name")
                    file_size = message.get("file_size")
                    sha256 = message.get("sha256")
                    rec = self.announce_file(peer_id, file_id, file_name, file_size, sha256)
                    return {
                        "type": "search-result",
                        "status": "announced",
                        "file": rec.to_dict(),
                    }
            except DiscoveryError as exc:
                return {"type": "error", "error": str(exc)}

        elif msg_type == "search":
            query = message.get("file_name") or message.get("query", "")
            exact = bool(message.get("exact", False))
            results = self.search_file(query, exact_match=exact)
            return {
                "type": "search-result",
                "query": query,
                "found": len(results) > 0,
                "status": "available" if results else "not available",
                "results": results,
            }

        else:
            return {
                "type": "error",
                "error": f"Unsupported discovery message type: {msg_type}",
            }
