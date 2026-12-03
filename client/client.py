"""TP4 client: TLS 1.3 + Google login (OIDC) + the TP3 E2E client.

Order (TP4 §4.1): TLS connection -> AUTH_CHALLENGE -> Google login with that
nonce -> AUTH(id_token) -> AUTH_OK(client_id) -> TP3 HELLO with that client_id
-> SERVER_HELLO (pinned RSA, defence in depth) -> admin channel -> E2E.
"""

from __future__ import annotations

import argparse
import asyncio
import colorsys
import hashlib
import logging
import ssl
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from html import escape

from asyncio import StreamReader, StreamWriter
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from prompt_toolkit import PromptSession
from prompt_toolkit import print_formatted_text
from prompt_toolkit.formatted_text import HTML
from prompt_toolkit.patch_stdout import patch_stdout

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa as rsa_keys

from client.google_login import GoogleLoginError, GoogleOAuthConfig, google_login
from common.admin import ADMIN_TYPES, AdminChannel
from common.oidc import GOOGLE_ISSUERS, unverified_claims
from common.tls import client_ssl_context, describe_tls
from common.crypto import ecdh, fingerprint, gen_x25519, hkdf_extract_expand
from common.e2e import (
    E2EAuthenticationError,
    E2EProtocolError,
    E2EReplayError,
    receive_e2e,
    send_e2e,
)
from common.framing import FrameError, recv_frame, send_frame
from common.peer import PeerSession, derive_peer_session
from common.protocol import (
    AUTH,
    AUTH_CHALLENGE,
    AUTH_FAIL,
    AUTH_OK,
    ERROR,
    E2E,
    HELLO,
    PEER_INFO,
    PEER_LEFT,
    REGISTERED,
    SERVER_HELLO,
    decode_auth_ok,
    decode_peer_info,
    decode_peer_left,
    decode_server_hello,
    encode_hello,
    handshake_digest,
)

logger = logging.getLogger("tp4.client")


class HandshakeError(ValueError):
    """Raised when the server cannot be authenticated."""


class AuthRejectedError(ValueError):
    """Raised when the server answers AUTH_FAIL (message = server's reason)."""


# Receives the server's nonce and returns a Google ID Token bound to it.
TokenProvider = Callable[[str], Awaitable[str]]


@dataclass(frozen=True)
class ClientAuth:
    """TP4 §5.2: what the client keeps about its own authentication."""

    id_token: str
    email: str
    google_sub: str
    name: str
    client_id: bytes  # UUIDv4 atribuído pelo servidor no AUTH_OK


async def authenticate_client(
    reader: StreamReader,
    writer: StreamWriter,
    token_provider: TokenProvider,
) -> ClientAuth:
    """Receive AUTH_CHALLENGE, log in with its nonce, send AUTH, await AUTH_OK."""
    message_type, payload = await recv_frame(reader)
    if message_type != AUTH_CHALLENGE:
        raise HandshakeError(f"expected AUTH_CHALLENGE, received type 0x{message_type:02x}")
    nonce = payload.decode("ascii")

    id_token = await token_provider(nonce)
    await send_frame(writer, AUTH, id_token.encode("ascii"))

    message_type, payload = await recv_frame(reader)
    if message_type == AUTH_FAIL:
        raise AuthRejectedError(payload.decode("utf-8", errors="replace"))
    if message_type != AUTH_OK:
        raise HandshakeError(f"expected AUTH_OK, received type 0x{message_type:02x}")
    client_id, identity = decode_auth_ok(payload)
    return ClientAuth(
        id_token=id_token,
        email=identity["email"],
        google_sub=identity["sub"],
        name=identity["name"],
        client_id=client_id,
    )


@dataclass(frozen=True)
class ClientHandshake:
    """Authenticated connection state retained for the next protocol stage."""

    client_id: bytes
    private_key: X25519PrivateKey
    public_key: bytes
    server_public_key: bytes
    salt_srv: bytes
    certificate_der: bytes
    reader: StreamReader
    writer: StreamWriter


@dataclass(frozen=True)
class AdminClientConnection:
    """Authenticated administrative channel and its registration notice."""

    channel: AdminChannel
    confirmation: bytes
    known_peers: dict[bytes, tuple[bytes, bytes, str]]
    peers: dict[bytes, PeerSession]


def apply_peer_event(
    handshake: ClientHandshake,
    known_peers: dict[bytes, tuple[bytes, bytes, str]],
    peers: dict[bytes, PeerSession],
    message_type: int,
    plaintext: bytes,
) -> tuple[bytes, str] | None:
    """Update peer metadata and derived E2E keys; return a displayable event."""
    if message_type == PEER_INFO:
        peer_id, public_key, salt, email = decode_peer_info(plaintext)
        if peer_id == handshake.client_id:
            raise ValueError("server sent this client's own identity as a peer")
        peer_session = derive_peer_session(
            handshake.client_id,
            peer_id,
            handshake.private_key,
            public_key,
            handshake.salt_srv,
            salt,
        )
        peer_session.email = email
        known_peers[peer_id] = (public_key, salt, email)
        peers[peer_id] = peer_session
        return peer_id, fingerprint(public_key)
    if message_type == PEER_LEFT:
        peer_id = decode_peer_left(plaintext)
        known_peers.pop(peer_id, None)
        peers.pop(peer_id, None)
        return peer_id, "left"
    if message_type in (ERROR, REGISTERED):
        return None
    raise ValueError(f"unexpected administrative message 0x{message_type:02x}")


def resolve_peer_prefix(
    prefix: str,
    peer_ids: set[bytes],
    emails: dict[bytes, str] | None = None,
) -> bytes:
    """Resolve an e-mail, UUID, UUID prefix, or hex prefix to one known peer ID."""
    target = prefix.strip().lower()
    if "@" in target and emails is not None:
        matches = [peer_id for peer_id in peer_ids if emails.get(peer_id, "").lower() == target]
        if not matches:
            raise ValueError("nenhum peer conectado com esse e-mail")
        if len(matches) > 1:
            raise ValueError("usuário com várias sessões; use o prefixo do ID")
        return matches[0]
    normalized = target.replace("-", "")
    if not normalized:
        raise ValueError("informe o e-mail, ID ou prefixo do destinatário")
    matches = [peer_id for peer_id in peer_ids if peer_id.hex().startswith(normalized)]
    if not matches:
        raise ValueError("nenhum peer corresponde a esse ID")
    if len(matches) > 1:
        raise ValueError("prefixo ambíguo; informe mais caracteres do ID")
    return matches[0]


async def send_to_peer(
    handshake: ClientHandshake,
    admin: AdminClientConnection,
    command: str,
    attack: str | None = None,
) -> tuple[bytes, int, bytes]:
    """Parse ``/to <email|id-or-prefix> <message>`` and send it E2E."""
    parts = command.split(maxsplit=2)
    if len(parts) != 3 or parts[0] != "/to":
        raise ValueError("uso: /to <email|id_ou_prefixo> mensagem")
    emails = {peer_id: peer.email for peer_id, peer in admin.peers.items()}
    peer_id = resolve_peer_prefix(parts[1], set(admin.peers), emails)
    payload = await send_e2e(
        handshake.writer,
        handshake.client_id,
        peer_id,
        admin.peers[peer_id],
        parts[2].encode("utf-8"),
        attack=attack,
    )
    seq = int.from_bytes(payload[44:52], "big")
    return peer_id, seq, payload


def certificate_to_der(certificate_bytes: bytes) -> bytes:
    """Parse a PEM or DER certificate and return its canonical DER bytes."""
    if not isinstance(certificate_bytes, bytes):
        raise TypeError("certificate must be bytes")
    try:
        if b"-----BEGIN CERTIFICATE-----" in certificate_bytes:
            certificate = x509.load_pem_x509_certificate(certificate_bytes)
        else:
            certificate = x509.load_der_x509_certificate(certificate_bytes)
    except ValueError as exc:
        raise HandshakeError("pinned server certificate is invalid") from exc
    return certificate.public_bytes(serialization.Encoding.DER)


def verify_server_hello(
    pk_server: bytes,
    salt_srv: bytes,
    signature: bytes,
    certificate_der: bytes,
    pinned_certificate_der: bytes,
    pk_client: bytes,
    client_id: bytes,
) -> None:
    """Require the pinned certificate and verify the RSA-PSS handshake signature."""
    if certificate_der != pinned_certificate_der:
        raise HandshakeError("server certificate does not match the pinned certificate")

    try:
        certificate = x509.load_der_x509_certificate(certificate_der)
    except ValueError as exc:
        raise HandshakeError("server sent an invalid certificate") from exc

    public_key = certificate.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise HandshakeError("pinned certificate does not contain an RSA public key")
    if public_key.key_size < 2048:
        raise HandshakeError("server RSA key must be at least 2048 bits")

    digest = handshake_digest(pk_server, pk_client, client_id, salt_srv)
    try:
        public_key.verify(
            signature,
            digest,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            Prehashed(hashes.SHA256()),
        )
    except InvalidSignature as exc:
        raise HandshakeError("server handshake signature is invalid") from exc


async def perform_client_handshake(
    reader: StreamReader,
    writer: StreamWriter,
    pinned_certificate: bytes,
    client_id: bytes | None = None,
) -> ClientHandshake:
    """Send HELLO and authenticate SERVER_HELLO against the local certificate pin.

    In TP4 ``client_id`` is the value assigned by the server in AUTH_OK.
    """
    private_key, public_key = gen_x25519()
    if client_id is None:
        client_id = uuid.uuid4().bytes

    try:
        pinned_der = certificate_to_der(pinned_certificate)
        await send_frame(writer, HELLO, encode_hello(client_id, public_key))
        message_type, payload = await recv_frame(reader)
        if message_type != SERVER_HELLO:
            raise HandshakeError(f"expected SERVER_HELLO, received type 0x{message_type:02x}")

        try:
            pk_server, salt_srv, signature, certificate_der = decode_server_hello(payload)
        except (TypeError, ValueError) as exc:
            raise HandshakeError("invalid SERVER_HELLO payload") from exc

        verify_server_hello(
            pk_server,
            salt_srv,
            signature,
            certificate_der,
            pinned_der,
            public_key,
            client_id,
        )
        return ClientHandshake(
            client_id=client_id,
            private_key=private_key,
            public_key=public_key,
            server_public_key=pk_server,
            salt_srv=salt_srv,
            certificate_der=certificate_der,
            reader=reader,
            writer=writer,
        )
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, OSError):
            pass
        raise


async def open_tls_connection(
    host: str,
    port: int,
    tls_context: ssl.SSLContext,
    server_name: str | None = None,
) -> tuple[StreamReader, StreamWriter]:
    """Open TCP + TLS 1.3; the certificate chain and hostname are verified here.

    ``server_name`` is the name checked against the certificate (and sent as
    SNI). It defaults to ``host``; it differs only when connecting through a
    proxy/IP, e.g. the sniffing proxy used in the demo.
    """
    return await asyncio.open_connection(
        host,
        port,
        ssl=tls_context,
        server_hostname=server_name or host,
        ssl_handshake_timeout=15,
    )


async def connect_and_handshake(
    host: str,
    port: int,
    pinned_certificate_path: str | Path,
    tls_context: ssl.SSLContext,
    token_provider: TokenProvider,
    server_name: str | None = None,
) -> tuple[ClientAuth, ClientHandshake]:
    """TLS connection, OIDC authentication, then the TP3 authenticated handshake."""
    pinned_certificate = Path(pinned_certificate_path).read_bytes()
    reader, writer = await open_tls_connection(host, port, tls_context, server_name)
    try:
        auth = await authenticate_client(reader, writer, token_provider)
        handshake = await perform_client_handshake(
            reader, writer, pinned_certificate, client_id=auth.client_id
        )
        return auth, handshake
    except BaseException:
        writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, OSError):
            pass
        raise


async def establish_admin_channel(handshake: ClientHandshake) -> AdminClientConnection:
    """Derive C2S/S2C keys and receive the server's encrypted confirmation."""
    try:
        shared_secret = ecdh(handshake.private_key, handshake.server_public_key)
        key_c2s = hkdf_extract_expand(handshake.salt_srv, shared_secret, b"C2S")
        key_s2c = hkdf_extract_expand(handshake.salt_srv, shared_secret, b"S2C")
        del shared_secret

        channel = AdminChannel(
            handshake.reader,
            handshake.writer,
            key_send=key_c2s,
            key_recv=key_s2c,
            direction_send=0,
            direction_recv=1,
        )
        message_type, plaintext, _seq = await channel.recv_admin()
        if message_type != REGISTERED:
            raise HandshakeError("server did not send the registration confirmation")
        return AdminClientConnection(
            channel=channel, confirmation=plaintext, known_peers={}, peers={}
        )
    except Exception:
        handshake.writer.close()
        try:
            await handshake.writer.wait_closed()
        except (ConnectionError, OSError):
            pass
        raise


def make_token_provider(
    config: GoogleOAuthConfig,
    *,
    open_browser: bool = True,
    login_hint: str | None = None,
) -> TokenProvider:
    async def provider(nonce: str) -> str:
        if open_browser:
            _print_cli("…  Abrindo o navegador para login com o Google", "#94a3b8")
        return await google_login(
            config,
            nonce,
            open_browser=open_browser,
            login_hint=login_hint,
            on_url=lambda url: _print_cli(f"…  Faça login com o Google acessando:\n   {url}", "#94a3b8"),
        )

    return provider


def forged_token(nonce: str, audience: str) -> str:
    """A JWT with plausible Google claims but signed by an attacker's key."""
    attacker_key = rsa_keys.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    claims = {
        "iss": GOOGLE_ISSUERS[1],
        "aud": audience,
        "sub": "000000000000000000000",
        "email": "admin@example.com",
        "email_verified": True,
        "name": "Atacante",
        "nonce": nonce,
        "iat": now,
        "exp": now + 3600,
    }
    return jwt.encode(claims, attacker_key, algorithm="RS256", headers={"kid": "forjado"})


async def run_auth_attack(
    attack: str,
    host: str,
    port: int,
    tls_context: ssl.SSLContext,
    server_name: str | None,
    config: GoogleOAuthConfig,
    open_browser: bool,
    login_hint: str | None,
) -> None:
    """Demonstrate that unauthenticated or replayed identities are refused."""
    reader, writer = await open_tls_connection(host, port, tls_context, server_name)
    _print_cli(f"✓  TLS estabelecido · {describe_tls(writer)}", "#22c55e")
    try:
        if attack == "anonymous":
            _print_cli("⚠  Enviando HELLO do TP3 sem ID Token", "#fbbf24")
            message_type, _payload = await recv_frame(reader)  # AUTH_CHALLENGE ignorado
            await send_frame(writer, HELLO, encode_hello(uuid.uuid4().bytes, gen_x25519()[1]))
            message_type, payload = await recv_frame(reader)
        elif attack == "forged":
            _print_cli("⚠  Enviando ID Token forjado (assinado por outra chave)", "#fbbf24")
            auth = await authenticate_client(
                reader, writer, lambda nonce: _as_awaitable(forged_token(nonce, config.client_id))
            )
            raise AssertionError(f"servidor aceitou token forjado: {auth.email}")
        else:  # reuse
            auth = await authenticate_client(
                reader,
                writer,
                make_token_provider(config, open_browser=open_browser, login_hint=login_hint),
            )
            _print_cli(f"✓  1ª conexão autenticada como {auth.email}", "#22c55e")
            writer.close()
            _print_cli("⚠  Abrindo nova conexão e reapresentando o MESMO ID Token", "#fbbf24")
            reader, writer = await open_tls_connection(host, port, tls_context, server_name)
            await authenticate_client(reader, writer, lambda _nonce: _as_awaitable(auth.id_token))
            raise AssertionError("servidor aceitou o ID Token reutilizado")
        if message_type == AUTH_FAIL:
            raise AuthRejectedError(payload.decode("utf-8", errors="replace"))
    except AuthRejectedError as exc:
        _print_cli(f"✗  Servidor recusou a conexão · {exc}", "#f87171")
    finally:
        writer.close()


async def _as_awaitable(value: str) -> str:
    return value


async def _run_cli(
    host: str,
    port: int,
    pin_path: str,
    tls_context: ssl.SSLContext,
    token_provider: TokenProvider,
    server_name: str | None = None,
    attack: str | None = None,
) -> None:
    auth, handshake = await connect_and_handshake(
        host, port, pin_path, tls_context, token_provider, server_name
    )
    admin = await establish_admin_channel(handshake)
    session = PromptSession()
    with patch_stdout():
        _print_cli(f"✓  TLS · {describe_tls(handshake.writer)}", "#22c55e")
        _print_cli(f"✓  Autenticado pelo Google como {auth.name} <{auth.email}>", "#22c55e")
        _print_cli(
            "✓  Handshake TP3 autenticado · canal administrativo cifrado",
            "#22c55e",
        )
        _print_cli(
            f"ID  {uuid.UUID(bytes=handshake.client_id)}   ·   "
            f"{admin.confirmation.decode('utf-8', errors='replace')}",
            "#94a3b8",
        )
        _print_cli(
            "Use /to <email|id> <mensagem> · /peers · /whoami · /exit para sair.", "#64748b"
        )
        if attack is not None:
            _print_cli(f"⚠  Modo de demonstração ativo · {attack}", "#fbbf24")
        receiver = asyncio.create_task(_receive_messages(handshake, admin))
        try:
            while not receiver.done():
                try:
                    command = await session.prompt_async(HTML("<ansigreen>› </ansigreen>"))
                except EOFError:
                    break
                stripped = command.strip().lower()
                if stripped == "/exit":
                    _print_cli("Até logo.", "#94a3b8")
                    break
                if stripped == "/whoami":
                    claims = unverified_claims(auth.id_token)
                    _print_cli(
                        f"{auth.email} · sub={auth.google_sub} · "
                        f"meu fingerprint {fingerprint(handshake.public_key)} · "
                        f"token expira em {int(claims['exp'] - time.time())}s",
                        "#94a3b8",
                    )
                    continue
                if stripped == "/peers":
                    if not admin.peers:
                        _print_cli("Nenhum peer conectado.", "#94a3b8")
                    for peer_id, peer in admin.peers.items():
                        _print_cli(
                            f"●  {peer.email} · {uuid.UUID(bytes=peer_id)} · "
                            f"fingerprint {fingerprint(peer.public_key)}",
                            "#c084fc",
                        )
                    continue
                try:
                    peer_id, seq, _payload = await send_to_peer(handshake, admin, command, attack)
                    action = f" · {attack}" if attack is not None else ""
                    _print_cli(
                        f"↗  Enviada para {admin.peers[peer_id].email} · #{seq}{action}",
                        "#fbbf24" if attack is not None else "#60a5fa",
                    )
                except (ValueError, UnicodeError) as exc:
                    _print_cli(f"!  {exc}", "#fbbf24")
        finally:
            if not receiver.done():
                receiver.cancel()
            await asyncio.gather(receiver, return_exceptions=True)
            handshake.writer.close()
            try:
                await handshake.writer.wait_closed()
            except (ConnectionError, OSError):
                pass


def _print_cli(message: str, color: str) -> None:
    print_formatted_text(HTML(f"<style fg='{color}'>{escape(message)}</style>"))


def _print_incoming_message(sender_id: bytes, message: str, email: str = "") -> None:
    sender = escape(email or str(uuid.UUID(bytes=sender_id))[:8])
    body = escape(message)
    # Hash do ID, em vez do hash() embutido do Python, mantém a cor entre execuções.
    hue = int.from_bytes(hashlib.sha256(sender_id).digest()[:2], "big") % 360
    sender_color = _hsl_to_hex(hue, 72, 68)
    print_formatted_text(
        HTML(
            f"<style fg='#2dd4bf'>│</style>  "
            f"<b><style fg='{sender_color}'>{sender}</style></b>  "
            f"<style fg='#64748b'>›</style>  {body}"
        )
    )


def _hsl_to_hex(hue: int, saturation: int, lightness: int) -> str:
    """Convert an HSL color to RGB hex for readable, stable peer colors."""
    red, green, blue = colorsys.hls_to_rgb(
        hue / 360, lightness / 100, saturation / 100
    )
    return "#{:02x}{:02x}{:02x}".format(
        round(red * 255), round(green * 255), round(blue * 255)
    )


async def _receive_messages(
    handshake: ClientHandshake, admin: AdminClientConnection
) -> None:
    """Read and dispatch administrative and E2E frames from the server."""
    while True:
        try:
            message_type, payload = await recv_frame(handshake.reader)
        except (FrameError, asyncio.IncompleteReadError) as exc:
            if isinstance(exc, asyncio.IncompleteReadError) and exc.expected == 4 and not exc.partial:
                _print_cli("⚠  Conexão encerrada pelo servidor", "#f87171")
            else:
                _print_cli(f"⚠  Conexão encerrada · frame inválido ({exc})", "#f87171")
            handshake.writer.close()
            try:
                await handshake.writer.wait_closed()
            except (ConnectionError, OSError):
                pass
            return
        if message_type in ADMIN_TYPES:
            message_type, plaintext, _seq = admin.channel.decode_admin_frame(message_type, payload)
            if message_type == ERROR:
                _print_cli(f"!  Servidor · {plaintext.decode('utf-8', errors='replace')}", "#fbbf24")
                continue
            event = apply_peer_event(
                handshake,
                admin.known_peers,
                admin.peers,
                message_type,
                plaintext,
            )
            if event is not None:
                peer_id, detail = event
                if detail == "left":
                    _print_cli(f"←  Peer desconectou · {uuid.UUID(bytes=peer_id)}", "#94a3b8")
                else:
                    _print_cli(
                        f"●  Peer pronto · {admin.peers[peer_id].email} · "
                        f"{uuid.UUID(bytes=peer_id)} · fingerprint {detail}",
                        "#c084fc",
                    )
        elif message_type == E2E:
            try:
                sender_id, plaintext = receive_e2e(handshake.client_id, admin.peers, payload)
            except E2EReplayError:
                _print_cli("⚠  Mensagem rejeitada · replay detectado", "#fbbf24")
                continue
            except E2EAuthenticationError:
                _print_cli("⚠  Mensagem rejeitada · autenticação inválida", "#f87171")
                continue
            except E2EProtocolError as exc:
                _print_cli(f"⚠  Mensagem rejeitada · {exc}", "#fbbf24")
                continue
            message = plaintext.decode("utf-8", errors="replace")
            _print_incoming_message(sender_id, message, admin.peers[sender_id].email)
        else:
            raise FrameError(f"tipo de frame inesperado: 0x{message_type:02x}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Cliente TP4: TLS 1.3 + login Google + E2E")
    parser.add_argument("--host", default="localhost", help="nome do servidor (deve constar no certificado TLS)")
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument(
        "--server-name",
        help="nome verificado no certificado, se --host for um IP/proxy (padrão: --host)",
    )
    parser.add_argument(
        "--cafile",
        help="SOMENTE desenvolvimento: AC local em vez da cadeia do sistema (Let's Encrypt)",
    )
    parser.add_argument("--pin", default="client/certs/server.crt", help="certificado RSA pinado do TP3")
    parser.add_argument("--google-credentials", default="client_secret.json")
    parser.add_argument("--login-hint", help="e-mail sugerido na tela de login do Google")
    parser.add_argument("--no-browser", action="store_true", help="só imprime a URL de login")
    parser.add_argument("--attack", choices=("bitflip", "replay"), help="altera ou repete os frames E2E enviados")
    parser.add_argument(
        "--auth-attack",
        choices=("anonymous", "forged", "reuse"),
        help="demonstra rejeição: sem token, token forjado ou token reutilizado",
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if args.auth_attack is None and not Path(args.pin).is_file():
        parser.error(f"certificado pinado do TP3 não encontrado: {args.pin} (veja COMO-USAR.md)")
    try:
        config = GoogleOAuthConfig.load(args.google_credentials)
        tls_context = client_ssl_context(args.cafile)
        if args.auth_attack is not None:
            asyncio.run(
                run_auth_attack(
                    args.auth_attack,
                    args.host,
                    args.port,
                    tls_context,
                    args.server_name,
                    config,
                    not args.no_browser,
                    args.login_hint,
                )
            )
            return
        provider = make_token_provider(
            config, open_browser=not args.no_browser, login_hint=args.login_hint
        )
        asyncio.run(
            _run_cli(
                args.host,
                args.port,
                args.pin,
                tls_context,
                provider,
                args.server_name,
                args.attack,
            )
        )
    except KeyboardInterrupt:
        logger.info("cliente interrompido")
    except ssl.SSLCertVerificationError as exc:
        logger.error("TLS recusado: certificado/hostname inválido (%s)", exc.verify_message)
        raise SystemExit(1) from exc
    except AuthRejectedError as exc:
        logger.error("autenticação recusada pelo servidor: %s", exc)
        raise SystemExit(1) from exc
    except (HandshakeError, GoogleLoginError, FrameError, OSError) as exc:
        logger.error("conexão falhou: %s", exc)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
