"""TCP framing for E1 control messages.

A control message on the wire is:

    +-------------------+------------------------------+
    | 4-byte length     | JSON object (UTF-8)          |
    | big-endian uint32 | exactly `length` bytes       |
    +-------------------+------------------------------+

The length counts only the JSON bytes. It does not count the 4-byte header.

Binary file bytes are not part of this frame. After a "file-data-start"
control message, later phases send exactly `file_size` raw bytes in pieces
of at most CHUNK_SIZE (64 KB). Those bytes have no JSON header of their own,
because the receiver already knows how many bytes to expect.

This module only frames and parses control messages. It does not open
sockets and it does not copy files.
"""

from __future__ import annotations

import json

HEADER_SIZE = 4
CHUNK_SIZE = 64 * 1024
MAX_CONTROL_MESSAGE_BYTES = 1024 * 1024

MESSAGE_TYPES = (
    "register",
    "announce",
    "search",
    "search-result",
    "file-request",
    "file-data-start",
    "file-complete",
    "file-reject",
    "error",
)


class ProtocolError(ValueError):
    """A control frame is missing, too large, or not valid JSON."""


def encode_control_message(message: dict) -> bytes:
    """Return one complete frame: 4-byte length plus UTF-8 JSON.

    `message` must be a dictionary with a known string `type`.
    The JSON is compact and keeps Unicode characters as UTF-8.
    """
    payload = _encode_payload(message)
    return len(payload).to_bytes(HEADER_SIZE, "big") + payload


def decode_control_message(frame: bytes) -> dict:
    """Decode one complete frame.

    `frame` must be exactly the 4-byte header plus the JSON bytes it
    declares. Extra or missing bytes raise ProtocolError.
    """
    if not isinstance(frame, (bytes, bytearray)):
        raise ProtocolError("Control frame must be bytes.")

    if len(frame) < HEADER_SIZE:
        raise ProtocolError("Control frame is missing the 4-byte length header.")

    length = message_length_from_header(frame[:HEADER_SIZE])
    payload = bytes(frame[HEADER_SIZE:])

    if len(payload) != length:
        raise ProtocolError(
            f"Control frame length mismatch: header says {length} bytes, "
            f"payload has {len(payload)} bytes."
        )

    return _decode_payload(payload)


def message_length_from_header(header: bytes) -> int:
    """Read the JSON byte count from a 4-byte big-endian header."""
    if not isinstance(header, (bytes, bytearray)) or len(header) != HEADER_SIZE:
        raise ProtocolError("Length header must be exactly 4 bytes.")

    length = int.from_bytes(header, "big")

    if length <= 0:
        raise ProtocolError("Control message length must be greater than zero.")

    if length > MAX_CONTROL_MESSAGE_BYTES:
        raise ProtocolError(
            f"Control message of {length} bytes exceeds the "
            f"{MAX_CONTROL_MESSAGE_BYTES}-byte limit."
        )

    return length


class ControlMessageBuffer:
    """Reassemble control messages when TCP delivers partial or joined reads.

    TCP does not preserve write boundaries. One `recv` may return half of a
    header, or two complete messages. `feed` accepts those bytes and returns
    every control message that is now complete.
    """

    def __init__(self) -> None:
        self._buffer = bytearray()
        self._expected_length: int | None = None

    @property
    def pending_bytes(self) -> int:
        """Bytes stored so far that do not yet form a complete message."""
        return len(self._buffer)

    def feed(self, data: bytes) -> list[dict]:
        """Add newly read bytes and return zero or more complete messages."""
        if not isinstance(data, (bytes, bytearray)):
            raise ProtocolError("Socket data must be bytes.")

        if data:
            self._buffer.extend(data)

        messages: list[dict] = []

        while True:
            if self._expected_length is None:
                if len(self._buffer) < HEADER_SIZE:
                    break

                header = bytes(self._buffer[:HEADER_SIZE])
                self._expected_length = message_length_from_header(header)
                del self._buffer[:HEADER_SIZE]

            if len(self._buffer) < self._expected_length:
                break

            payload = bytes(self._buffer[: self._expected_length])
            del self._buffer[: self._expected_length]
            self._expected_length = None
            messages.append(_decode_payload(payload))

        return messages


def _encode_payload(message: dict) -> bytes:
    _validate_message(message)

    try:
        encoded = json.dumps(
            message,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise ProtocolError("Control message is not JSON-serializable.") from error

    if len(encoded) > MAX_CONTROL_MESSAGE_BYTES:
        raise ProtocolError(
            f"Control message of {len(encoded)} bytes exceeds the "
            f"{MAX_CONTROL_MESSAGE_BYTES}-byte limit."
        )

    return encoded


def _decode_payload(payload: bytes) -> dict:
    try:
        text = payload.decode("utf-8")
        message = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ProtocolError("Control payload is not UTF-8 JSON.") from error

    _validate_message(message)
    return message


def _validate_message(message: dict) -> None:
    if not isinstance(message, dict):
        raise ProtocolError("Control message must be a JSON object.")

    message_type = message.get("type")

    if not isinstance(message_type, str) or message_type not in MESSAGE_TYPES:
        raise ProtocolError(
            "Control message type must be one of: "
            + ", ".join(MESSAGE_TYPES)
            + "."
        )
