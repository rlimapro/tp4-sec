import asyncio
import struct
import unittest

from cryptography.hazmat.primitives.asymmetric import rsa

from common.framing import MAX_FRAME, FrameError, recv_frame, send_frame
from common.protocol import AUTH_CHALLENGE
from server.handshake_server import handle_handshake_client
from tests.helpers import FakeGoogle


class MemoryWriter:
    def __init__(self):
        self.data = bytearray()
        self.closed = False

    def write(self, data):
        self.data.extend(data)

    async def drain(self):
        pass

    def get_extra_info(self, name):
        return ("memory", 0) if name == "peername" else None

    def close(self):
        self.closed = True

    async def wait_closed(self):
        pass


def make_reader(data: bytes, *, eof: bool = True) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    if eof:
        reader.feed_eof()
    return reader


class FramingTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        # The handler never reaches the signature step with invalid frames,
        # so an in-memory key and an empty certificate are enough here.
        cls.signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.google = FakeGoogle()

    async def run_server_handler(self, data: bytes) -> MemoryWriter:
        writer = MemoryWriter()
        await handle_handshake_client(
            make_reader(data),
            writer,
            self.signing_key,
            b"",
            {},
            asyncio.Lock(),
            authenticator=self.google.authenticator(),
        )
        return writer

    async def assert_only_auth_challenge_was_sent(self, writer):
        reader = make_reader(bytes(writer.data))
        frame_type, _nonce = await recv_frame(reader)
        self.assertEqual(frame_type, AUTH_CHALLENGE)
        self.assertEqual(reader._buffer, b"")

    async def test_send_and_receive_roundtrip(self):
        writer = MemoryWriter()
        await send_frame(writer, 0x7F, b"mensagem")
        reader = make_reader(bytes(writer.data))

        self.assertEqual(await recv_frame(reader), (0x7F, b"mensagem"))

    async def test_consecutive_frames_keep_their_boundaries(self):
        writer = MemoryWriter()
        await send_frame(writer, 0x01, b"Alice")
        await send_frame(writer, 0x05, b"Bruno")
        reader = make_reader(bytes(writer.data))

        self.assertEqual(await recv_frame(reader), (0x01, b"Alice"))
        self.assertEqual(await recv_frame(reader), (0x05, b"Bruno"))

    async def test_zero_and_oversized_lengths_are_rejected(self):
        for length in (0, MAX_FRAME + 1):
            with self.subTest(length=length), self.assertRaises(FrameError):
                await recv_frame(make_reader(struct.pack("!I", length)))

    async def test_oversized_length_closes_server_connection(self):
        writer = await self.run_server_handler(struct.pack("!I", MAX_FRAME + 1))

        self.assertTrue(writer.closed)
        await self.assert_only_auth_challenge_was_sent(writer)

    async def test_truncated_frame_closes_server_connection_without_crashing_handler(self):
        writer = await self.run_server_handler(struct.pack("!I", 5) + b"\x01ab")

        self.assertTrue(writer.closed)
        await self.assert_only_auth_challenge_was_sent(writer)


if __name__ == "__main__":
    unittest.main()
