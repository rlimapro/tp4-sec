import asyncio
import unittest

from client.client import (
    apply_peer_event,
    authenticate_client,
    establish_admin_channel,
    perform_client_handshake,
    send_to_peer,
)
from common.e2e import E2EProtocolError, MAX_PLAINTEXT, receive_e2e, send_e2e
from common.framing import recv_frame, send_frame
from common.protocol import E2E, ERROR
from server.handshake_server import (
    ConnectionLimiter,
    HandshakeError,
    handle_handshake_client,
    register_session,
)
from tests.helpers import FakeGoogle, MemoryWriter, make_certificate
from cryptography.hazmat.primitives.asymmetric import rsa


class RendezvousTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.certificate = make_certificate(self.signing_key)
        self.google = FakeGoogle()
        self.authenticator = self.google.authenticator()
        self.sessions = {}
        self.lock = asyncio.Lock()
        self.clients = []

    async def connect_client(self, email="alice@example.com", limiter=None):
        client_reader = asyncio.StreamReader()
        server_reader = asyncio.StreamReader()
        client_writer = MemoryWriter(server_reader)
        server_writer = MemoryWriter(client_reader)
        task = asyncio.create_task(
            handle_handshake_client(
                server_reader,
                server_writer,
                self.signing_key,
                self.certificate,
                self.sessions,
                self.lock,
                limiter,
                authenticator=self.authenticator,
            )
        )
        auth = await authenticate_client(
            client_reader, client_writer, self.google.provider(email=email)
        )
        handshake = await perform_client_handshake(
            client_reader, client_writer, self.certificate, client_id=auth.client_id
        )
        admin = await establish_admin_channel(handshake)
        connection = (handshake, admin, client_writer, task)
        self.clients.append(connection)
        return connection

    async def receive_peer_event(self, handshake, admin):
        message_type, plaintext, _seq = await admin.channel.recv_admin()
        return apply_peer_event(
            handshake, admin.known_peers, admin.peers, message_type, plaintext
        )

    async def test_three_clients_learn_all_other_peers_and_leave(self):
        first = await self.connect_client("alice@example.com")
        second = await self.connect_client("bruno@example.com")
        third = await self.connect_client("carla@example.com")
        first_hs, first_admin, *_ = first
        second_hs, second_admin, *_ = second
        third_hs, third_admin, *_ = third

        # New clients learn all existing peers; existing clients learn the newcomer.
        self.assertEqual((await self.receive_peer_event(second_hs, second_admin))[0], first_hs.client_id)
        self.assertEqual((await self.receive_peer_event(first_hs, first_admin))[0], second_hs.client_id)
        self.assertEqual((await self.receive_peer_event(third_hs, third_admin))[0], first_hs.client_id)
        self.assertEqual((await self.receive_peer_event(third_hs, third_admin))[0], second_hs.client_id)
        self.assertEqual((await self.receive_peer_event(first_hs, first_admin))[0], third_hs.client_id)
        self.assertEqual((await self.receive_peer_event(second_hs, second_admin))[0], third_hs.client_id)

        self.assertEqual(set(first_admin.known_peers), {second_hs.client_id, third_hs.client_id})
        self.assertEqual(set(second_admin.known_peers), {first_hs.client_id, third_hs.client_id})
        self.assertEqual(set(third_admin.known_peers), {first_hs.client_id, second_hs.client_id})
        self.assertEqual(
            first_admin.peers[second_hs.client_id].key_send,
            second_admin.peers[first_hs.client_id].key_recv,
        )
        self.assertEqual(
            first_admin.peers[second_hs.client_id].key_recv,
            second_admin.peers[first_hs.client_id].key_send,
        )
        for handshake, admin, *_ in self.clients:
            self.assertNotIn(handshake.client_id, admin.known_peers)
            self.assertNotIn(handshake.client_id, admin.peers)

        # TP4: PEER_INFO carries the verified e-mail; it can address the peer.
        self.assertEqual(first_admin.peers[second_hs.client_id].email, "bruno@example.com")
        self.assertEqual(third_admin.known_peers[first_hs.client_id][2], "alice@example.com")
        self.assertEqual(self.sessions[first_hs.client_id]["email"], "alice@example.com")
        self.assertEqual(self.sessions[first_hs.client_id]["google_sub"], "sub-alice@example.com")
        first_peer = first_admin.peers[second_hs.client_id]
        resolved_peer, sent_seq, sent_payload = await send_to_peer(
            first_hs,
            first_admin,
            "/to bruno@example.com oi, Bruno",
        )
        self.assertEqual((resolved_peer, sent_seq), (second_hs.client_id, 0))
        frame_type, received_payload = await recv_frame(second_hs.reader)
        self.assertEqual(frame_type, E2E)
        self.assertEqual(received_payload, sent_payload)  # relay preserves the bytes
        self.assertEqual(
            receive_e2e(second_hs.client_id, second_admin.peers, received_payload),
            (first_hs.client_id, "oi, Bruno".encode("utf-8")),
        )

        second_peer = second_admin.peers[first_hs.client_id]
        for message in (b"resposta", b"segunda mensagem"):
            await send_e2e(
                second_hs.writer,
                second_hs.client_id,
                first_hs.client_id,
                second_peer,
                message,
            )
            frame_type, received_payload = await recv_frame(first_hs.reader)
            self.assertEqual(frame_type, E2E)
            self.assertEqual(
                receive_e2e(first_hs.client_id, first_admin.peers, received_payload),
                (second_hs.client_id, message),
            )
        self.assertEqual(third_hs.reader._buffer, b"")

        missing_recipient = b"Z" * 16
        opaque_payload = (
            b"N" * 12
            + first_hs.client_id
            + missing_recipient
            + (0).to_bytes(8, "big")
            + b"T" * 16
        )
        await send_frame(first_hs.writer, E2E, opaque_payload)
        message_type, admin_payload = await recv_frame(first_hs.reader)
        self.assertEqual(message_type, ERROR)
        _, error_text, _ = first_admin.channel.decode_admin_frame(message_type, admin_payload)
        self.assertEqual(error_text.decode("utf-8"), "Destinatário indisponível")

        with self.assertRaises(E2EProtocolError):
            await send_e2e(
                first_hs.writer,
                first_hs.client_id,
                second_hs.client_id,
                first_peer,
                b"x" * (MAX_PLAINTEXT + 1),
            )
        self.assertEqual(first_peer.seq_send, 1)

        third[2].close()
        await third[3]
        self.assertEqual((await self.receive_peer_event(first_hs, first_admin))[0], third_hs.client_id)
        self.assertEqual((await self.receive_peer_event(second_hs, second_admin))[0], third_hs.client_id)
        self.assertNotIn(third_hs.client_id, first_admin.known_peers)
        self.assertNotIn(third_hs.client_id, second_admin.known_peers)
        self.assertNotIn(third_hs.client_id, first_admin.peers)
        self.assertNotIn(third_hs.client_id, second_admin.peers)

    async def test_simultaneous_arrivals_keep_confirmation_before_peer_info(self):
        first, second = await asyncio.gather(self.connect_client(), self.connect_client())
        first_hs, first_admin, *_ = first
        second_hs, second_admin, *_ = second
        self.assertEqual((await self.receive_peer_event(first_hs, first_admin))[0], second_hs.client_id)
        self.assertEqual((await self.receive_peer_event(second_hs, second_admin))[0], first_hs.client_id)
        self.assertEqual(set(first_admin.known_peers), {second_hs.client_id})
        self.assertEqual(set(second_admin.known_peers), {first_hs.client_id})

    async def test_reconnect_gets_new_client_id_and_peers_get_fresh_material(self):
        old_a = await self.connect_client("alice@example.com")
        b = await self.connect_client("bruno@example.com")
        old_hs, old_admin, old_writer, old_task = old_a
        b_hs, b_admin, *_ = b
        await self.receive_peer_event(old_hs, old_admin)
        await self.receive_peer_event(b_hs, b_admin)
        old_peer_key = b_admin.peers[old_hs.client_id].key_send

        old_writer.close()
        await old_task
        self.assertEqual(await self.receive_peer_event(b_hs, b_admin), (old_hs.client_id, "left"))

        # Same Google user reconnects: full login + handshake, new server-assigned ID.
        new_hs, new_admin, *_ = await self.connect_client("alice@example.com")
        notice = await self.receive_peer_event(b_hs, b_admin)
        await self.receive_peer_event(new_hs, new_admin)

        self.assertEqual(notice[0], new_hs.client_id)
        self.assertNotEqual(old_hs.client_id, new_hs.client_id)
        self.assertNotEqual(old_hs.public_key, new_hs.public_key)
        self.assertNotEqual(old_hs.salt_srv, new_hs.salt_srv)
        self.assertNotEqual(old_peer_key, b_admin.peers[new_hs.client_id].key_send)
        self.assertEqual(
            b_admin.known_peers[new_hs.client_id],
            (new_hs.public_key, new_hs.salt_srv, "alice@example.com"),
        )
        self.assertEqual(self.sessions[new_hs.client_id]["seq_recv"], -1)
        self.assertNotIn(old_hs.client_id, self.sessions)

    async def test_already_registered_client_id_is_refused(self):
        existing = {"writer": MemoryWriter(asyncio.StreamReader())}
        self.sessions[b"I" * 16] = existing
        with self.assertRaises(HandshakeError):
            await register_session(b"I" * 16, {}, self.sessions, self.lock, "peer")
        self.assertIs(self.sessions[b"I" * 16], existing)  # a sessão original fica intacta
        self.assertFalse(existing["writer"].closed)
        del self.sessions[b"I" * 16]

    async def test_connection_limit_rejects_excess_connection_safely(self):
        limiter = ConnectionLimiter(1)
        self.assertTrue(await limiter.acquire())
        server_reader = asyncio.StreamReader()
        client_reader = asyncio.StreamReader()
        writer = MemoryWriter(client_reader)
        await handle_handshake_client(
            server_reader,
            writer,
            self.signing_key,
            self.certificate,
            self.sessions,
            self.lock,
            limiter,
            authenticator=self.authenticator,
        )
        self.assertTrue(writer.closed)
        self.assertEqual(limiter.active, 1)
        await limiter.release()
        self.assertEqual(limiter.active, 0)

    async def test_accepted_connection_releases_limiter_on_disconnect(self):
        limiter = ConnectionLimiter(1)
        client = await self.connect_client(limiter=limiter)
        self.assertEqual(limiter.active, 1)

        client[2].close()
        await client[3]

        self.assertEqual(limiter.active, 0)

    async def test_clean_eof_before_hello_is_not_logged_as_rejected_handshake(self):
        server_reader = asyncio.StreamReader()
        server_reader.feed_eof()
        writer = MemoryWriter(asyncio.StreamReader())

        with self.assertLogs("tp4.handshake_server", level="INFO") as captured:
            await handle_handshake_client(
                server_reader,
                writer,
                self.signing_key,
                self.certificate,
                self.sessions,
                self.lock,
                authenticator=self.authenticator,
            )

        log_text = "\n".join(captured.output)
        self.assertIn("conexão encerrada antes do HELLO", log_text)
        self.assertNotIn("handshake rejeitado", log_text)

    async def test_server_logs_do_not_contain_peer_key_or_salt(self):
        with self.assertLogs("tp4.handshake_server", level="INFO") as captured:
            client = await self.connect_client()
            handshake = client[0]
            client[2].close()
            await client[3]
        log_text = "\n".join(captured.output)
        self.assertIn(handshake.client_id.hex(), log_text)
        self.assertIn("desconexão:", log_text)
        self.assertNotIn("handshake rejeitado", log_text)
        self.assertNotIn(handshake.public_key.hex(), log_text)
        self.assertNotIn(handshake.salt_srv.hex(), log_text)

    async def test_logs_never_contain_the_id_token(self):
        tokens = []
        provider = self.google.provider()

        async def recording_provider(nonce):
            tokens.append(await provider(nonce))
            return tokens[-1]

        client_reader = asyncio.StreamReader()
        server_reader = asyncio.StreamReader()
        client_writer = MemoryWriter(server_reader)
        server_writer = MemoryWriter(client_reader)
        with self.assertLogs("tp4", level="INFO") as captured:
            task = asyncio.create_task(
                handle_handshake_client(
                    server_reader, server_writer, self.signing_key, self.certificate,
                    self.sessions, self.lock, authenticator=self.authenticator,
                )
            )
            await authenticate_client(client_reader, client_writer, recording_provider)
            client_writer.close()
            await task
        log_text = "\n".join(captured.output)
        self.assertIn("usuário autenticado: email=alice@example.com", log_text)
        self.assertNotIn(tokens[0], log_text)
        self.assertNotIn(tokens[0].split(".")[2], log_text)

    async def asyncTearDown(self):
        for _handshake, _admin, writer, task in self.clients:
            writer.close()
        for _handshake, _admin, _writer, task in self.clients:
            if not task.done():
                await task


if __name__ == "__main__":
    unittest.main()
