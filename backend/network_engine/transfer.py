"""Direct peer-to-peer TCP file transfer and integrity verification for E1.

Implements FR6 (direct peer-to-peer file transfer over TCP) and FR8 (SHA-256
file integrity verification).
Supports 64 KB streaming, concurrent transfers, partial read/write recovery,
path traversal defense, and automatic cleanup of incomplete files.
"""

from __future__ import annotations

import os
import socket
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from network_engine.integrity import checksums_match, sha256_file
from network_engine.protocol import (
    CHUNK_SIZE,
    HEADER_SIZE,
    ControlMessageBuffer,
    ProtocolError,
    decode_control_message,
    encode_control_message,
)


class TransferError(Exception):
    """Raised when a P2P transfer cannot be completed."""


class SecurityError(TransferError):
    """Raised when an unsafe path or directory traversal is detected."""


@dataclass
class TransferResult:
    """Outcome of a peer-to-peer file transfer."""

    success: bool
    file_id: str
    file_name: str
    bytes_transferred: int
    expected_sha256: str = ""
    actual_sha256: str = ""
    error_message: str = ""
    destination_path: str | None = None
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Convert result to a dictionary."""
        return {
            "success": self.success,
            "file_id": self.file_id,
            "file_name": self.file_name,
            "bytes_transferred": self.bytes_transferred,
            "expected_sha256": self.expected_sha256,
            "actual_sha256": self.actual_sha256,
            "error_message": self.error_message,
            "destination_path": self.destination_path,
            "elapsed_seconds": round(self.elapsed_seconds, 4),
        }


def sanitize_filename(filename: str) -> str:
    """Sanitize and validate an incoming filename against directory traversal.

    Rejects filenames containing directory components, path separators, or control characters.
    """
    if not filename or not isinstance(filename, str):
        raise SecurityError("Filename must be a non-empty string.")

    raw = filename.strip()
    if "/" in raw or "\\" in raw:
        raise SecurityError(f"Filename contains path separators: {filename!r}")

    if raw in (".", "..") or raw.startswith(".."):
        raise SecurityError(f"Potentially malicious filename: {filename!r}")

    if "\x00" in raw:
        raise SecurityError("Filename contains invalid null characters.")

    cleaned = Path(raw).name.strip()
    if not cleaned or cleaned in (".", ".."):
        raise SecurityError(f"Invalid filename: {filename!r}")

    return cleaned


def resolve_safe_path(base_dir: str | Path, filename: str) -> Path:
    """Resolve a destination path ensuring it remains strictly inside base_dir."""
    safe_name = sanitize_filename(filename)
    base = Path(base_dir).resolve()
    target = (base / safe_name).resolve()

    try:
        # Python 3.9+ Path.is_relative_to
        if not target.is_relative_to(base):
            raise SecurityError(f"Path traversal detected: {filename}")
    except AttributeError:
        # Fallback for earlier versions
        if not str(target).startswith(str(base)):
            raise SecurityError(f"Path traversal detected: {filename}")

    return target


def recv_exact(sock: socket.socket, count: int, timeout: float = 30.0) -> bytes:
    """Read exactly count bytes from a socket, handling partial reads.

    Raises ConnectionError if the remote side closes the connection early.
    """
    sock.settimeout(timeout)
    buf = bytearray()
    while len(buf) < count:
        needed = count - len(buf)
        chunk = sock.recv(min(needed, CHUNK_SIZE))
        if not chunk:
            raise ConnectionError(
                f"Socket closed unexpectedly while reading data: received {len(buf)} of {count} bytes."
            )
        buf.extend(chunk)
    return bytes(buf)


class PeerServer:
    """Direct TCP Server run by a peer to service incoming file download requests.

    Streams files to requesters in fixed 64 KB chunks directly (FR6) without
    routing traffic through any central intermediary.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        storage_dir: str | Path = ".",
        max_concurrent_transfers: int = 5,
    ) -> None:
        self.host = host
        self.requested_port = port
        self.storage_dir = Path(storage_dir).resolve()
        self.max_concurrent_transfers = max_concurrent_transfers

        self._server_socket: socket.socket | None = None
        self._assigned_port: int = 0
        self._is_running = False
        self._threads: list[threading.Thread] = []
        self._lock = threading.Lock()
        # file_id -> absolute Path or (Path, sha256)
        self._file_registry: dict[str, tuple[Path, str | None]] = {}

    @property
    def port(self) -> int:
        """The actual listening port."""
        return self._assigned_port

    @property
    def is_running(self) -> bool:
        """True if server is actively listening."""
        return self._is_running

    def register_file(self, file_id: str, file_path: str | Path, sha256: str | None = None) -> None:
        """Explicitly register a file ID to a local file on disk."""
        path = Path(file_path).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"Cannot register non-existent file: {path}")
        with self._lock:
            self._file_registry[file_id] = (path, sha256)

    def start(self) -> int:
        """Bind socket, start listener thread, and return bound port."""
        if self._is_running:
            return self._assigned_port

        self.storage_dir.mkdir(parents=True, exist_ok=True)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.requested_port))
        sock.listen(self.max_concurrent_transfers * 2)

        self._server_socket = sock
        self._assigned_port = sock.getsockname()[1]
        self._is_running = True

        accept_thread = threading.Thread(
            target=self._accept_loop,
            name=f"PeerServer-{self._assigned_port}",
            daemon=True,
        )
        accept_thread.start()
        self._threads.append(accept_thread)
        return self._assigned_port

    def stop(self) -> None:
        """Stop listening and close socket."""
        self._is_running = False
        if self._server_socket:
            try:
                self._server_socket.close()
            except Exception:
                pass
            self._server_socket = None

    def _accept_loop(self) -> None:
        while self._is_running and self._server_socket:
            try:
                client_sock, client_addr = self._server_socket.accept()
            except (OSError, socket.error):
                break

            worker = threading.Thread(
                target=self._handle_client,
                args=(client_sock, client_addr),
                daemon=True,
            )
            worker.start()

    def _resolve_requested_file(self, file_id: str, file_name: str) -> tuple[Path, str]:
        """Locate file path and its SHA-256 hash."""
        with self._lock:
            if file_id and file_id in self._file_registry:
                path, stored_hash = self._file_registry[file_id]
                digest = stored_hash if stored_hash else sha256_file(path)
                return path, digest

        # If not registered by ID, check storage_dir by file_name safely
        if not file_name:
            raise FileNotFoundError(f"File ID '{file_id}' not found and no filename provided.")

        safe_path = resolve_safe_path(self.storage_dir, file_name)
        if not safe_path.is_file():
            raise FileNotFoundError(f"Requested file does not exist: {file_name}")

        digest = sha256_file(safe_path)
        return safe_path, digest

    def _handle_client(self, client_sock: socket.socket, client_addr: tuple[str, int]) -> None:
        client_sock.settimeout(15.0)
        buffer = ControlMessageBuffer()

        try:
            # 1. Read file-request control frame
            request_msg: dict[str, Any] | None = None
            while request_msg is None:
                data = client_sock.recv(4096)
                if not data:
                    return
                messages = buffer.feed(data)
                if messages:
                    request_msg = messages[0]
                    break

            if request_msg.get("type") != "file-request":
                reject = encode_control_message({
                    "type": "file-reject",
                    "file_id": request_msg.get("file_id", ""),
                    "error": f"Expected 'file-request', got '{request_msg.get('type')}'",
                })
                client_sock.sendall(reject)
                return

            file_id = request_msg.get("file_id", "")
            file_name = request_msg.get("file_name", "")

            # 2. Locate requested file safely
            try:
                file_path, file_sha256 = self._resolve_requested_file(file_id, file_name)
            except (FileNotFoundError, SecurityError) as err:
                reject = encode_control_message({
                    "type": "file-reject",
                    "file_id": file_id,
                    "error": str(err),
                })
                client_sock.sendall(reject)
                return

            file_size = file_path.stat().st_size

            # 3. Send file-data-start control frame
            start_frame = encode_control_message({
                "type": "file-data-start",
                "file_id": file_id,
                "file_name": file_path.name,
                "file_size": file_size,
                "sha256": file_sha256,
            })
            client_sock.sendall(start_frame)

            # 4. Stream raw binary file bytes in 64 KB chunks
            with file_path.open("rb") as src:
                while True:
                    chunk = src.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    client_sock.sendall(chunk)

            # 5. Read client completion acknowledgment (optional)
            try:
                client_sock.settimeout(5.0)
                ack_bytes = client_sock.recv(4096)
                if ack_bytes:
                    buffer.feed(ack_bytes)
            except (socket.timeout, socket.error):
                pass

        except Exception:
            pass
        finally:
            try:
                client_sock.close()
            except Exception:
                pass


class PeerClient:
    """Direct TCP Client that downloads a file from another peer.

    Handles streaming 64 KB chunk downloads, partial reads, independent SHA-256
    hash calculation, checksum verification, and cleanup of incomplete or
    corrupted downloads (FR6 & FR8).
    """

    def __init__(self, download_dir: str | Path = "downloads", timeout: float = 30.0) -> None:
        self.download_dir = Path(download_dir).resolve()
        self.timeout = timeout

    def download_file(
        self,
        peer_host: str,
        peer_port: int,
        file_id: str,
        file_name: str,
        expected_sha256: str | None = None,
        progress_callback: Callable[[int, int], None] | None = None,
    ) -> TransferResult:
        """Download a file directly from a peer over TCP.

        Returns a TransferResult object detailing success, bytes, verified hash,
        and saved path.
        """
        start_time = time.time()
        self.download_dir.mkdir(parents=True, exist_ok=True)

        # Validate and sanitize filename before attempting download
        try:
            safe_filename = sanitize_filename(file_name)
            final_path = resolve_safe_path(self.download_dir, safe_filename)
        except SecurityError as sec_err:
            return TransferResult(
                success=False,
                file_id=file_id,
                file_name=file_name,
                bytes_transferred=0,
                error_message=f"Security rejection: {sec_err}",
                elapsed_seconds=time.time() - start_time,
            )

        # Temporary partial file to ensure incomplete downloads never overwrite or persist
        temp_name = f"{safe_filename}.part.{uuid.uuid4().hex[:8]}"
        temp_path = self.download_dir / temp_name

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)

        bytes_written = 0
        server_declared_sha = ""
        server_declared_size = 0

        try:
            sock.connect((peer_host, peer_port))

            # 1. Send file-request control frame
            request_frame = encode_control_message({
                "type": "file-request",
                "file_id": file_id,
                "file_name": safe_filename,
            })
            sock.sendall(request_frame)

            # 2. Read response control frame
            buffer = ControlMessageBuffer()
            response_msg: dict[str, Any] | None = None

            while response_msg is None:
                data = sock.recv(4096)
                if not data:
                    raise ConnectionError("Server closed connection before answering file-request.")
                messages = buffer.feed(data)
                if messages:
                    response_msg = messages[0]
                    break

            msg_type = response_msg.get("type")

            if msg_type == "file-reject":
                err_msg = response_msg.get("error", "Peer rejected the file request.")
                return TransferResult(
                    success=False,
                    file_id=file_id,
                    file_name=safe_filename,
                    bytes_transferred=0,
                    error_message=f"Peer rejected request: {err_msg}",
                    elapsed_seconds=time.time() - start_time,
                )

            if msg_type != "file-data-start":
                return TransferResult(
                    success=False,
                    file_id=file_id,
                    file_name=safe_filename,
                    bytes_transferred=0,
                    error_message=f"Unexpected control message from peer: {msg_type}",
                    elapsed_seconds=time.time() - start_time,
                )

            server_declared_size = response_msg.get("file_size", 0)
            server_declared_sha = response_msg.get("sha256", "").strip().lower()

            if expected_sha256 and not checksums_match(expected_sha256, server_declared_sha):
                return TransferResult(
                    success=False,
                    file_id=file_id,
                    file_name=safe_filename,
                    bytes_transferred=0,
                    expected_sha256=expected_sha256,
                    actual_sha256=server_declared_sha,
                    error_message="Checksum mismatch: Peer's declared checksum does not match expected checksum before transfer.",
                    elapsed_seconds=time.time() - start_time,
                )

            # 3. Stream binary file bytes directly into temp file and compute SHA-256
            import hashlib
            hasher = hashlib.sha256()

            with temp_path.open("wb") as out:
                remaining = server_declared_size

                # Any residual bytes in buffer after control message
                if buffer.pending_bytes > 0:
                    pass

                while remaining > 0:
                    chunk_to_read = min(remaining, CHUNK_SIZE)
                    chunk = sock.recv(chunk_to_read)
                    if not chunk:
                        raise ConnectionError(
                            f"Connection dropped prematurely: received {bytes_written} of {server_declared_size} bytes."
                        )
                    out.write(chunk)
                    hasher.update(chunk)
                    bytes_written += len(chunk)
                    remaining -= len(chunk)

                    if progress_callback:
                        progress_callback(bytes_written, server_declared_size)

            actual_sha256 = hasher.hexdigest().lower()
            target_expected_sha = expected_sha256.lower() if expected_sha256 else server_declared_sha

            # 4. Checksum verification (FR8)
            if not checksums_match(target_expected_sha, actual_sha256):
                # Checksum mismatch: delete corrupt file immediately
                if temp_path.exists():
                    temp_path.unlink()

                # Notify peer of failure
                try:
                    reject_frame = encode_control_message({
                        "type": "file-reject",
                        "file_id": file_id,
                        "error": "Checksum verification failed on received file.",
                    })
                    sock.sendall(reject_frame)
                except Exception:
                    pass

                return TransferResult(
                    success=False,
                    file_id=file_id,
                    file_name=safe_filename,
                    bytes_transferred=bytes_written,
                    expected_sha256=target_expected_sha,
                    actual_sha256=actual_sha256,
                    error_message=f"Checksum mismatch: expected {target_expected_sha}, calculated {actual_sha256}.",
                    elapsed_seconds=time.time() - start_time,
                )

            # 5. Success: atomically replace temp file to final destination
            if final_path.exists():
                final_path.unlink()
            temp_path.replace(final_path)

            # 6. Send file-complete acknowledgment
            try:
                complete_frame = encode_control_message({
                    "type": "file-complete",
                    "file_id": file_id,
                    "status": "ok",
                    "sha256": actual_sha256,
                })
                sock.sendall(complete_frame)
            except Exception:
                pass

            return TransferResult(
                success=True,
                file_id=file_id,
                file_name=safe_filename,
                bytes_transferred=bytes_written,
                expected_sha256=target_expected_sha,
                actual_sha256=actual_sha256,
                destination_path=str(final_path),
                elapsed_seconds=time.time() - start_time,
            )

        except Exception as exc:
            # Clean up incomplete partial file on connection failure, timeout, or error
            if temp_path.exists():
                try:
                    temp_path.unlink()
                except Exception:
                    pass

            return TransferResult(
                success=False,
                file_id=file_id,
                file_name=safe_filename,
                bytes_transferred=bytes_written,
                expected_sha256=expected_sha256 or server_declared_sha,
                actual_sha256="",
                error_message=f"Transfer aborted: {str(exc)}",
                elapsed_seconds=time.time() - start_time,
            )
        finally:
            try:
                sock.close()
            except Exception:
                pass
