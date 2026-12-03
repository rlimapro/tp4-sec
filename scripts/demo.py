"""Automated TP4 demo: TLS 1.3 + OIDC rejections + TP3 E2E and attacks.

Runs everything on localhost with REAL TLS sockets. Two things are simulated
so the demo works offline and without accounts:
  * a local CA replaces Let's Encrypt (same chain + hostname validation);
  * a fake identity provider signs ID Tokens in place of Google (the server
    runs the same GoogleIdTokenVerifier, only the JWKS source changes).

    python scripts/demo.py
"""

from __future__ import annotations

import asyncio
import logging
import ssl
import struct
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric import rsa

from client.client import (
    AuthRejectedError,
    apply_peer_event,
    authenticate_client,
    connect_and_handshake,
    establish_admin_channel,
    forged_token,
    open_tls_connection,
)
from common.crypto import gen_x25519
from common.e2e import E2EAuthenticationError, E2EReplayError, receive_e2e, send_e2e
from common.framing import recv_frame, send_frame
from common.protocol import AUTH_FAIL, E2E, HELLO, encode_hello
from common.tls import client_ssl_context, describe_tls, server_ssl_context
from scripts.gen_dev_tls import generate_dev_tls
from scripts.sniff_proxy import start_proxy
from server.auth import AuthPolicy
from server.handshake_server import handle_handshake_client
from tests.helpers import AUDIENCE, FakeGoogle, make_certificate


def title(text: str) -> None:
    print(f"\n=== {text} ===")


def ok(text: str) -> None:
    print(f"  ✓ {text}")


def refused(text: str) -> None:
    print(f"  ✗ {text}")


class Demo:
    def __init__(self, workdir: Path):
        self.tls = generate_dev_tls(workdir / "tls", ["localhost", "127.0.0.1"])
        self.signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.certificate = make_certificate(self.signing_key, "tp4-demo")
        self.pin = workdir / "server.der"
        self.pin.write_bytes(self.certificate)
        self.google = FakeGoogle()
        self.authenticator = self.google.authenticator(
            AuthPolicy(allowed_domains=frozenset({"example.com"}), max_sessions_per_user=2)
        )
        self.sessions: dict = {}
        self.lock = asyncio.Lock()
        self.writers = []
        self.client_tls = client_ssl_context(self.tls.ca_certificate)

    async def start(self) -> None:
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

    async def connect(self, email: str, port: int | None = None):
        auth, handshake = await connect_and_handshake(
            "127.0.0.1", port or self.port, self.pin, self.client_tls,
            self.google.provider(email=email, name=email.split("@")[0].title()),
            server_name="localhost",
        )
        self.writers.append(handshake.writer)
        admin = await establish_admin_channel(handshake)
        return auth, handshake, admin

    async def try_token(self, label: str, provider) -> None:
        reader, writer = await open_tls_connection("127.0.0.1", self.port, self.client_tls, "localhost")
        try:
            auth = await authenticate_client(reader, writer, provider)
            ok(f"{label}: aceito como {auth.email}")
        except AuthRejectedError as exc:
            refused(f"{label}: {exc}")
        finally:
            writer.close()

    async def tls_scene(self) -> None:
        title("1. TLS 1.3 no canal cliente-servidor")
        reader, writer = await open_tls_connection("127.0.0.1", self.port, self.client_tls, "localhost")
        ok(f"conexão estabelecida · {describe_tls(writer)} · hostname 'localhost' verificado")
        writer.close()
        try:
            await open_tls_connection("127.0.0.1", self.port, self.client_tls, "servidor-falso.example")
        except ssl.SSLCertVerificationError as exc:
            refused(f"hostname errado: {exc.verify_message}")
        try:
            await open_tls_connection("127.0.0.1", self.port, client_ssl_context(), "localhost")
        except ssl.SSLCertVerificationError as exc:
            refused(f"certificado fora da cadeia confiável: {exc.verify_message}")
        legacy = ssl.create_default_context(cafile=str(self.tls.ca_certificate))
        legacy.maximum_version = ssl.TLSVersion.TLSv1_2
        try:
            await open_tls_connection("127.0.0.1", self.port, legacy, "localhost")
        except (ssl.SSLError, ConnectionError):
            refused("cliente limitado a TLS 1.2: servidor exige TLS 1.3")

    async def oidc_scene(self) -> None:
        title("2. OAuth 2.0 / OIDC: só usuários autenticados entram")
        reader, writer = await open_tls_connection("127.0.0.1", self.port, self.client_tls, "localhost")
        await recv_frame(reader)  # AUTH_CHALLENGE
        await send_frame(writer, HELLO, encode_hello(b"\x00" * 16, gen_x25519()[1]))
        frame_type, reason = await recv_frame(reader)
        assert frame_type == AUTH_FAIL
        refused(f"anônimo (HELLO sem ID Token): {reason.decode()}")
        writer.close()

        async def forged(nonce):
            return forged_token(nonce, AUDIENCE)

        now = int(time.time())
        g = self.google
        await self.try_token("token forjado", forged)
        await self.try_token("token expirado", g.provider(iat=now - 7200, exp=now - 3600))
        await self.try_token("aud de outro app", g.provider(aud="outro.apps.googleusercontent.com"))
        await self.try_token("iss falso", g.provider(iss="https://evil.example"))
        await self.try_token("e-mail não verificado", g.provider(email_verified=False))
        await self.try_token("domínio fora da política", g.provider(email="eve@gmail.com"))

        stolen = []

        async def capture(nonce):
            stolen.append(g.issue(nonce, email="alice@example.com"))
            return stolen[-1]

        await self.try_token("login legítimo", capture)

        async def replay(_nonce):
            return stolen[0]

        await self.try_token("mesmo token em outra conexão", replay)

    async def e2e_scene(self) -> None:
        title("3. Integração com o TP3 (handshake dentro do TLS + E2E)")
        captured = bytearray()
        proxy = await start_proxy(
            "127.0.0.1", 0, "127.0.0.1", self.port, lambda _d, data: captured.extend(data)
        )
        proxy_port = proxy.sockets[0].getsockname()[1]
        auth_a, a, admin_a = await self.connect("alice@example.com", proxy_port)
        auth_b, b, admin_b = await self.connect("bruno@example.com", proxy_port)
        _auth_c, c, admin_c = await self.connect("carla@example.com", proxy_port)
        for hs, admin, count in ((a, admin_a, 2), (b, admin_b, 2), (c, admin_c, 2)):
            for _ in range(count):
                message_type, plaintext, _ = await admin.channel.recv_admin()
                apply_peer_event(hs, admin.known_peers, admin.peers, message_type, plaintext)
        ok("3 usuários autenticados; client_id atribuído pelo servidor; peers identificados por e-mail")
        for peer in admin_a.peers.values():
            print(f"      Alice conhece {peer.email}")

        peer_ab = admin_a.peers[b.client_id]

        async def deliver(**kwargs):
            await send_e2e(a.writer, a.client_id, b.client_id, peer_ab, **kwargs)

        async def receive():
            frame_type, payload = await recv_frame(b.reader)
            assert frame_type == E2E
            return payload

        await deliver(plaintext="oi, Bruno".encode())
        ok(f"Bruno decifrou: {receive_e2e(b.client_id, admin_b.peers, await receive())[1].decode()}")

        wire = bytes(captured)
        leaked = [
            label
            for label, value in (
                ("e-mail", auth_a.email.encode()),
                ("ID Token", auth_a.id_token.encode()),
                ("client_id", a.client_id),
                ("pk_C", a.public_key),
                ("salt_srv", a.salt_srv),
                ("mensagem", b"oi, Bruno"),
            )
            if value in wire
        ]
        ok(
            f"espião no caminho capturou {len(wire)} bytes de registros TLS; "
            f"metadados visíveis: {leaked or 'nenhum'}"
        )
        proxy.close()

        await deliver(plaintext=b"bitflip", attack="bitflip")
        try:
            receive_e2e(b.client_id, admin_b.peers, await receive())
        except E2EAuthenticationError:
            refused("bitflip: tag GCM inválida (conexão continua)")
        await deliver(plaintext=b"replay", attack="replay")
        receive_e2e(b.client_id, admin_b.peers, await receive())
        try:
            receive_e2e(b.client_id, admin_b.peers, await receive())
        except E2EReplayError:
            refused("replay: seq_no repetido")
        await deliver(plaintext="recuperação".encode())
        ok(f"após rejeições: {receive_e2e(b.client_id, admin_b.peers, await receive())[1].decode()}")

        _auth, d, _admin = await self.connect("alice@example.com")
        d.writer.write(struct.pack("!I", 0xFFFFFFFF))
        try:
            while True:  # descarta PEER_INFO pendentes até o servidor fechar
                await recv_frame(d.reader)
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            refused("framing inválido: servidor encerrou só a conexão afetada")
        await asyncio.sleep(0.2)  # deixa o servidor liberar a cota da conexão encerrada
        try:
            await self.connect("alice@example.com")
            await self.connect("alice@example.com")
        except AuthRejectedError as exc:
            refused(f"3ª sessão simultânea da Alice: {exc}")

    async def close(self) -> None:
        for writer in self.writers:
            writer.close()
        self.server.close()
        await self.server.wait_closed()


async def run() -> None:
    # Keep the output focused: asyncio reports every refused TLS handshake.
    logging.basicConfig(
        stream=sys.stdout, level=logging.WARNING, format="      [log do servidor] %(message)s"
    )
    logging.getLogger("asyncio").setLevel(logging.CRITICAL)
    with tempfile.TemporaryDirectory() as tmp:
        demo = Demo(Path(tmp))
        await demo.start()
        try:
            await demo.tls_scene()
            await demo.oidc_scene()
            await demo.e2e_scene()
        finally:
            await demo.close()
    print()


if __name__ == "__main__":
    asyncio.run(run())
