"""Unit tests for 4-byte big-endian JSON control frames."""

import json
import unittest

from network_engine.protocol import (
    CHUNK_SIZE,
    HEADER_SIZE,
    MAX_CONTROL_MESSAGE_BYTES,
    ControlMessageBuffer,
    ProtocolError,
    decode_control_message,
    encode_control_message,
    message_length_from_header,
)


class EncodeDecodeTests(unittest.TestCase):
    def test_round_trip_preserves_fields(self):
        message = {
            "type": "announce",
            "peer_id": "peer-a",
            "file_id": "file-1",
            "file_name": "notes.txt",
            "file_size": 12,
            "sha256": "a" * 64,
        }

        frame = encode_control_message(message)

        self.assertEqual(decode_control_message(frame), message)

    def test_header_is_four_byte_big_endian_length(self):
        message = {"type": "search", "file_name": "report.pdf"}
        payload = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        frame = encode_control_message(message)

        self.assertEqual(frame[:HEADER_SIZE], len(payload).to_bytes(4, "big"))
        self.assertEqual(frame[HEADER_SIZE:], payload)
        self.assertEqual(message_length_from_header(frame[:HEADER_SIZE]), len(payload))

    def test_unicode_file_name_is_utf8(self):
        message = {"type": "announce", "file_name": "café.txt"}
        frame = encode_control_message(message)

        self.assertIn("café.txt".encode("utf-8"), frame)
        self.assertEqual(decode_control_message(frame)["file_name"], "café.txt")

    def test_chunk_size_constant_is_64_kib(self):
        self.assertEqual(CHUNK_SIZE, 64 * 1024)

    def test_unknown_type_is_rejected(self):
        with self.assertRaises(ProtocolError):
            encode_control_message({"type": "upload"})

    def test_missing_type_is_rejected(self):
        with self.assertRaises(ProtocolError):
            encode_control_message({"peer_id": "peer-a"})

    def test_non_object_is_rejected(self):
        with self.assertRaises(ProtocolError):
            encode_control_message(["announce"])

    def test_unserializable_value_is_rejected(self):
        with self.assertRaises(ProtocolError):
            encode_control_message({"type": "error", "error": object()})

    def test_truncated_header_is_rejected(self):
        with self.assertRaises(ProtocolError):
            decode_control_message(b"\x00\x00")

    def test_length_mismatch_is_rejected(self):
        frame = encode_control_message({"type": "error", "error": "offline"})

        with self.assertRaises(ProtocolError):
            decode_control_message(frame[:-1])

        with self.assertRaises(ProtocolError):
            decode_control_message(frame + b" ")

    def test_zero_length_header_is_rejected(self):
        with self.assertRaises(ProtocolError):
            message_length_from_header(b"\x00\x00\x00\x00")

    def test_oversized_header_is_rejected(self):
        too_large = (MAX_CONTROL_MESSAGE_BYTES + 1).to_bytes(4, "big")

        with self.assertRaises(ProtocolError):
            message_length_from_header(too_large)

    def test_invalid_json_payload_is_rejected(self):
        payload = b"{not-json"
        frame = len(payload).to_bytes(4, "big") + payload

        with self.assertRaises(ProtocolError):
            decode_control_message(frame)

    def test_json_array_payload_is_rejected(self):
        payload = b"[1,2,3]"
        frame = len(payload).to_bytes(4, "big") + payload

        with self.assertRaises(ProtocolError):
            decode_control_message(frame)


class ControlMessageBufferTests(unittest.TestCase):
    def test_one_byte_at_a_time_still_decodes(self):
        frame = encode_control_message({
            "type": "file-request",
            "peer_id": "peer-b",
            "file_id": "file-9",
        })
        reader = ControlMessageBuffer()
        decoded = []

        for index, byte in enumerate(frame):
            decoded.extend(reader.feed(bytes([byte])))
            if index < len(frame) - 1:
                self.assertEqual(decoded, [])

        self.assertEqual(decoded, [{
            "type": "file-request",
            "peer_id": "peer-b",
            "file_id": "file-9",
        }])
        self.assertEqual(reader.pending_bytes, 0)

    def test_two_messages_in_one_read_are_split(self):
        first = encode_control_message({"type": "register", "peer_id": "peer-a"})
        second = encode_control_message({"type": "search", "file_name": "a.bin"})
        reader = ControlMessageBuffer()

        messages = reader.feed(first + second)

        self.assertEqual(messages[0]["type"], "register")
        self.assertEqual(messages[1]["type"], "search")
        self.assertEqual(reader.pending_bytes, 0)

    def test_split_between_header_and_body_waits(self):
        frame = encode_control_message({"type": "file-complete", "status": "ok"})
        reader = ControlMessageBuffer()

        self.assertEqual(reader.feed(frame[:2]), [])
        self.assertEqual(reader.pending_bytes, 2)
        self.assertEqual(reader.feed(frame[2:HEADER_SIZE]), [])
        # The header has been consumed. The body has not arrived yet.
        self.assertEqual(reader.pending_bytes, 0)

        messages = reader.feed(frame[HEADER_SIZE:])

        self.assertEqual(messages[0]["type"], "file-complete")
        self.assertEqual(reader.pending_bytes, 0)

    def test_incomplete_body_is_not_returned_early(self):
        frame = encode_control_message({"type": "file-reject", "error": "busy"})
        reader = ControlMessageBuffer()

        self.assertEqual(reader.feed(frame[:HEADER_SIZE + 1]), [])
        messages = reader.feed(frame[HEADER_SIZE + 1:])

        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0]["error"], "busy")

    def test_oversized_length_does_not_wait_for_the_body(self):
        reader = ControlMessageBuffer()
        header = (MAX_CONTROL_MESSAGE_BYTES + 5).to_bytes(4, "big")

        with self.assertRaises(ProtocolError):
            reader.feed(header)

    def test_empty_feed_returns_nothing(self):
        reader = ControlMessageBuffer()

        self.assertEqual(reader.feed(b""), [])
        self.assertEqual(reader.pending_bytes, 0)


if __name__ == "__main__":
    unittest.main()
