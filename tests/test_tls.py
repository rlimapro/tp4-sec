"""TLS 1.3 over real localhost sockets, with a local CA standing in for Let's Encrypt."""

import asyncio
import ssl
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa

from client.client import (
    AuthRejectedError,
    apply_peer_event,
    connect_and_handshake,
    establish_admin_channel,
    open_tls_connection,
    authenticate_client,
)
from common.e2e import receive_e2e, send_e2e
from common.framing import recv_frame
from common.protocol import E2E
from common.tls import client_ssl_context, describe_tls, server_ssl_context
from scripts.gen_dev_tls import generate_dev_tls
from scripts.sniff_proxy import start_proxy
from server.handshake_server import handle_handshake_client
from tests.helpers import FakeGoogle, make_certificate


class TLSTransportTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.tls = generate_dev_tls(base / "ok", ["localhost", "127.0.0.1"])
        cls.other_ca = generate_dev_tls(base / "outra", ["localhost"]).ca_certificate
        cls.signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.certificate = make_certificate(cls.signing_key)
        cls.pin_path = base / "server.der"
        cls.pin_path.write_bytes(cls.certificate)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    async def asyncSetUp(self):
        self.google = FakeGoogle()
        self.authenticator = self.google.authenticator()
        self.sessions = {}
        self.lock = asyncio.Lock()
        self.server = await asyncio.start_server(
            lambda r, w: handle_handshake_client(
                r, w, self.signing_key, self.certificate, self.sessions, self.lock,
                authenticator=self.authenticator,
            ),
            "127.0.0.1",
            0,
            ssl=server_ssl_context(self.tls.fullchain, self.tls.private_key),
        )
        self.port = self.server.sockets[0].getsockname()[1]
        self.writers = []

    async def asyncTearDown(self):
        for writer in self.writers:
            writer.close()
        self.server.close()
        await self.server.wait_closed()

    async def connect(self, email, port=None, server_name="localhost"):
        auth, handshake = await connect_and_handshake(
            "127.0.0.1",
            port or self.port,
            self.pin_path,
            client_ssl_context(self.tls.ca_certificate),
            self.google.provider(email=email),
            server_name=server_name,
        )
        self.writers.append(handshake.writer)
        admin = await establish_admin_channel(handshake)
        return auth, handshake, admin

    async def next_peer(self, handshake, admin):
        message_type, plaintext, _ = await admin.channel.recv_admin()
        return apply_peer_event(handshake, admin.known_peers, admin.peers, message_type, plaintext)

    async def exchange_message(self, port=None):
        auth_a, hs_a, admin_a = await self.connect("alice@example.com", port)
        auth_b, hs_b, admin_b = await self.connect("bruno@example.com", port)
        await self.next_peer(hs_a, admin_a)
        await self.next_peer(hs_b, admin_b)
        await send_e2e(hs_a.writer, hs_a.client_id, hs_b.client_id, admin_a.peers[hs_b.client_id], b"oi via TLS")
        frame_type, payload = await recv_frame(hs_b.reader)
        self.assertEqual(frame_type, E2E)
        self.assertEqual(receive_e2e(hs_b.client_id, admin_b.peers, payload)[1], b"oi via TLS")
        return auth_a, hs_a, hs_b

    async def test_full_tp3_flow_runs_inside_tls_1_3(self):
        _auth, hs_a, _hs_b = await self.exchange_message()
        ssl_object = hs_a.writer.get_extra_info("ssl_object")
        self.assertEqual(ssl_object.version(), "TLSv1.3")
        self.assertIn("TLSv1.3", describe_tls(hs_a.writer))
        self.assertIn(ssl_object.cipher()[0], {
            "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
        })

    async def test_wrong_hostname_is_rejected(self):
        with self.assertRaises(ssl.SSLCertVerificationError) as ctx:
            await open_tls_connection(
                "127.0.0.1", self.port, client_ssl_context(self.tls.ca_certificate), "outro.example"
            )
        self.assertIn("Hostname mismatch", ctx.exception.verify_message)

    async def test_certificate_from_untrusted_ca_is_rejected(self):
        for context in (client_ssl_context(self.other_ca), client_ssl_context()):
            with self.subTest(), self.assertRaises(ssl.SSLCertVerificationError):
                await open_tls_connection("127.0.0.1", self.port, context, "localhost")

    async def test_tls_1_2_client_is_refused(self):
        context = ssl.create_default_context(cafile=str(self.tls.ca_certificate))
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        # The server aborts with UNSUPPORTED_PROTOCOL; the client sees an SSL
        # alert or a reset, depending on timing.
        with self.assertRaises((ssl.SSLError, ConnectionError)):
            await open_tls_connection("127.0.0.1", self.port, context, "localhost")

    async def test_unauthenticated_user_is_rejected_inside_tls(self):
        reader, writer = await open_tls_connection(
            "127.0.0.1", self.port, client_ssl_context(self.tls.ca_certificate), "localhost"
        )
        self.writers.append(writer)

        async def no_valid_token(_nonce):
            return "token-invalido"

        with self.assertRaises(AuthRejectedError):
            await authenticate_client(reader, writer, no_valid_token)
        self.assertEqual(self.sessions, {})

    async def test_sniffer_on_the_path_sees_no_metadata(self):
        captured = bytearray()
        records = []

        def observe(direction, data):
            captured.extend(data)
            records.append(data[0])

        proxy = await start_proxy("127.0.0.1", 0, "127.0.0.1", self.port, observe)
        proxy_port = proxy.sockets[0].getsockname()[1]
        try:
            auth_a, hs_a, hs_b = await self.exchange_message(proxy_port)
        finally:
            for writer in self.writers:
                writer.close()
            proxy.close()

        wire = bytes(captured)
        self.assertGreater(len(wire), 1000)
        for secret in (
            b"alice@example.com",
            b"bruno@example.com",
            auth_a.id_token.encode(),
            hs_a.client_id,
            hs_b.client_id,
            hs_a.public_key,
            hs_a.salt_srv,
            b"Registro confirmado",
            b"oi via TLS",
        ):
            self.assertNotIn(secret, wire)
        # Only TLS record types were seen on the wire.
        self.assertTrue(set(records) <= {20, 21, 22, 23})


if __name__ == "__main__":
    unittest.main()
