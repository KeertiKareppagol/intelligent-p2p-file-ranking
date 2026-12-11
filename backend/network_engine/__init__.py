"""E1 Computer Networks engine.

Exposes:
- Control-message framing and buffer reassembly (Phase 2)
- Streaming SHA-256 integrity verification (Phase 2)
- Peer discovery and file publication registry (Phase 3)
- Direct peer-to-peer TCP file transfer and verification (Phases 4 & 5)
- High-level E1 interface facade for inter-engine integration (Phase 8)
"""

from network_engine.discovery import (
    AnnouncedFile,
    DiscoveryEngine,
    DiscoveryError,
    PeerRecord,
)
from network_engine.integrity import checksums_match, sha256_file, sha256_stream
from network_engine.interface import E1NetworkInterface
from network_engine.protocol import (
    CHUNK_SIZE,
    HEADER_SIZE,
    ControlMessageBuffer,
    ProtocolError,
    decode_control_message,
    encode_control_message,
)
from network_engine.transfer import (
    PeerClient,
    PeerServer,
    SecurityError,
    TransferError,
    TransferResult,
    resolve_safe_path,
    sanitize_filename,
)

__all__ = [
    "CHUNK_SIZE",
    "HEADER_SIZE",
    "AnnouncedFile",
    "ControlMessageBuffer",
    "DiscoveryEngine",
    "DiscoveryError",
    "E1NetworkInterface",
    "PeerClient",
    "PeerRecord",
    "PeerServer",
    "ProtocolError",
    "SecurityError",
    "TransferError",
    "TransferResult",
    "checksums_match",
    "decode_control_message",
    "encode_control_message",
    "resolve_safe_path",
    "sanitize_filename",
    "sha256_file",
    "sha256_stream",
]
