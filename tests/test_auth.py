import asyncio
import base64
import hashlib
import time
import unittest
import urllib.parse
import uuid
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import rsa

from client import google_login as login_module
from client.client import (
    AuthRejectedError,
    authenticate_client,
    establish_admin_channel,
    forged_token,
    perform_client_handshake,
)
from client.google_login import GoogleLoginError, GoogleOAuthConfig, google_login
from common.crypto import gen_x25519
from common.framing import recv_frame, send_frame
from common.protocol import AUTH_CHALLENGE, AUTH_FAIL, HELLO, encode_hello
from server.auth import AuthPolicy
from server.handshake_server import handle_handshake_client
from tests.helpers import AUDIENCE, FakeGoogle, MemoryWriter, make_certificate


class ServerAuthenticationTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.certificate = make_certificate(cls.signing_key)

    async def asyncSetUp(self):
        self.google = FakeGoogle()
        self.sessions = {}
        self.lock = asyncio.Lock()
        self.tasks = []
        self.writers = []

    def start_connection(self, authenticator):
        client_reader = asyncio.StreamReader()
        server_reader = asyncio.StreamReader()
        client_writer = MemoryWriter(server_reader)
        server_writer = MemoryWriter(client_reader)
        task = asyncio.create_task(
            handle_handshake_client(
                server_reader, server_writer, self.signing_key, self.certificate,
                self.sessions, self.lock, authenticator=authenticator,
            )
        )
        self.tasks.append(task)
        self.writers.append(client_writer)
        return client_reader, client_writer, server_writer, task

    async def connect(self, authenticator, provider):
        reader, writer, _server_writer, task = self.start_connection(authenticator)
        auth = await authenticate_client(reader, writer, provider)
        handshake = await perform_client_handshake(
            reader, writer, self.certificate, client_id=auth.client_id
        )
        await establish_admin_channel(handshake)
        return auth, writer, task

    async def assert_rejected(self, authenticator, provider, reason):
        before = dict(self.sessions)
        reader, writer, server_writer, task = self.start_connection(authenticator)
        with self.assertRaises(AuthRejectedError) as ctx:
            await authenticate_client(reader, writer, provider)
        self.assertIn(reason, str(ctx.exception))
        await task
        self.assertTrue(server_writer.closed)
        self.assertEqual(self.sessions, before)  # nenhuma sessão nova registrada

    async def test_anonymous_client_sending_hello_is_rejected(self):
        reader, writer, server_writer, task = self.start_connection(self.google.authenticator())
        frame_type, _nonce = await recv_frame(reader)
        self.assertEqual(frame_type, AUTH_CHALLENGE)
        await send_frame(writer, HELLO, encode_hello(uuid.uuid4().bytes, gen_x25519()[1]))
        frame_type, reason = await recv_frame(reader)
        self.assertEqual(frame_type, AUTH_FAIL)
        self.assertIn("autenticação exigida", reason.decode())
        await task
        self.assertTrue(server_writer.closed)
        self.assertEqual(self.sessions, {})

    async def test_forged_token_is_rejected(self):
        async def provider(nonce):
            return forged_token(nonce, AUDIENCE)

        await self.assert_rejected(self.google.authenticator(), provider, "kid")

    async def test_token_from_previous_connection_is_rejected(self):
        authenticator = self.google.authenticator()
        captured = []
        honest = self.google.provider()

        async def capture(nonce):
            captured.append(await honest(nonce))
            return captured[-1]

        await self.connect(authenticator, capture)

        async def replay(_nonce):
            return captured[0]  # valid signature, aud, exp... but old nonce

        await self.assert_rejected(authenticator, replay, "nonce")

    async def test_domain_allow_list_and_block_list(self):
        policy = AuthPolicy(
            allowed_domains=frozenset({"alu.ufc.br"}),
            blocked_emails=frozenset({"Mallory@alu.ufc.br"}),
        )
        authenticator = self.google.authenticator(policy)
        await self.assert_rejected(
            authenticator, self.google.provider(email="eve@gmail.com"), "domínio gmail.com"
        )
        await self.assert_rejected(
            authenticator, self.google.provider(email="mallory@alu.ufc.br"), "bloqueado"
        )
        auth, *_ = await self.connect(authenticator, self.google.provider(email="ana@alu.ufc.br"))
        self.assertEqual(auth.email, "ana@alu.ufc.br")

    async def test_sessions_per_user_limit_and_release(self):
        authenticator = self.google.authenticator(AuthPolicy(max_sessions_per_user=1))
        provider = self.google.provider(email="alice@example.com", sub="42")
        auth, writer, task = await self.connect(authenticator, provider)
        self.assertEqual(authenticator.active_sessions("42"), 1)
        await self.assert_rejected(authenticator, provider, "limite")

        # Other users are not affected by Alice's quota.
        await self.connect(authenticator, self.google.provider(email="bruno@example.com"))

        writer.close()
        await task
        self.assertEqual(authenticator.active_sessions("42"), 0)
        await self.connect(authenticator, provider)

    async def test_session_ends_when_the_id_token_expires(self):
        authenticator = self.google.authenticator()
        reader, writer, server_writer, task = self.start_connection(authenticator)
        auth = await authenticate_client(
            reader, writer, self.google.provider(sub="77", exp=int(time.time()) + 1)
        )
        handshake = await perform_client_handshake(
            reader, writer, self.certificate, client_id=auth.client_id
        )
        admin = await establish_admin_channel(handshake)
        self.assertIn(auth.client_id, self.sessions)

        frame_type, payload = await asyncio.wait_for(recv_frame(reader), timeout=5)
        _, notice, _ = admin.channel.decode_admin_frame(frame_type, payload)
        self.assertIn("Sessão expirada", notice.decode())
        await asyncio.wait_for(task, timeout=5)
        self.assertTrue(server_writer.closed)
        self.assertNotIn(auth.client_id, self.sessions)
        self.assertEqual(authenticator.active_sessions("77"), 0)

    async def test_auth_timeout_closes_the_connection(self):
        authenticator = self.google.authenticator(timeout=0.05)
        reader, _writer, server_writer, task = self.start_connection(authenticator)
        self.assertEqual((await recv_frame(reader))[0], AUTH_CHALLENGE)
        frame_type, reason = await recv_frame(reader)
        self.assertEqual(frame_type, AUTH_FAIL)
        self.assertIn("tempo esgotado", reason.decode())
        await task
        self.assertTrue(server_writer.closed)

    async def asyncTearDown(self):
        for writer in self.writers:
            writer.close()
        await asyncio.gather(*self.tasks)


class GoogleLoginFlowTests(unittest.IsolatedAsyncioTestCase):
    """Authorization Code + PKCE with the browser and Google's endpoints simulated."""

    async def asyncSetUp(self):
        self.google = FakeGoogle()
        self.config = GoogleOAuthConfig(AUDIENCE, "segredo-do-app-desktop")

    async def browser(self, url, *, tamper_state=False):
        """Act as the browser after the user approves: follow the redirect."""
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        self.authorization_request = query
        state = "atacante" if tamper_state else query["state"]
        redirect = f"{query['redirect_uri']}/?code=codigo-123&state={state}"
        parts = urllib.parse.urlsplit(redirect)
        reader, writer = await asyncio.open_connection(parts.hostname, parts.port)
        writer.write(f"GET /?{parts.query} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        await writer.drain()
        self.browser_page = await reader.read()
        writer.close()

    def fake_token_endpoint(self, config, code, code_verifier, redirect_uri):
        self.exchange = {"code": code, "verifier": code_verifier, "redirect_uri": redirect_uri}
        return {"id_token": self.google.issue(self.authorization_request["nonce"])}

    async def run_login(self, nonce, **browser_kwargs):
        tasks = []

        def on_url(url):
            tasks.append(asyncio.create_task(self.browser(url, **browser_kwargs)))

        with patch.object(login_module, "_exchange_code", self.fake_token_endpoint):
            try:
                return await google_login(self.config, nonce, open_browser=False, on_url=on_url, timeout=5)
            finally:
                await asyncio.gather(*tasks)

    async def test_authorization_request_and_pkce_exchange(self):
        id_token = await self.run_login("nonce-do-servidor")
        request = self.authorization_request
        self.assertEqual(request["response_type"], "code")
        self.assertEqual(request["scope"], "openid email profile")
        self.assertEqual(request["code_challenge_method"], "S256")
        self.assertEqual(request["nonce"], "nonce-do-servidor")
        self.assertEqual(request["client_id"], AUDIENCE)
        self.assertTrue(request["redirect_uri"].startswith("http://127.0.0.1:"))

        # The verifier sent to the token endpoint matches the earlier challenge.
        digest = hashlib.sha256(self.exchange["verifier"].encode()).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        self.assertEqual(challenge, request["code_challenge"])
        self.assertNotIn(self.exchange["verifier"], str(request))  # never in the URL
        self.assertEqual(self.exchange["code"], "codigo-123")
        self.assertEqual(self.exchange["redirect_uri"], request["redirect_uri"])
        self.assertIn(b"Login conclu", self.browser_page)
        self.google.verifier().verify(id_token, "nonce-do-servidor")

    async def test_state_mismatch_is_rejected(self):
        with self.assertRaises(GoogleLoginError) as ctx:
            await self.run_login("n", tamper_state=True)
        self.assertIn("state", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
