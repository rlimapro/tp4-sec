"""Server-side OIDC authentication and authorization (TP4 §3).

Runs inside the TLS tunnel, *before* the TP3 HELLO:

    servidor -> cliente  AUTH_CHALLENGE(nonce)
    cliente  -> servidor AUTH(id_token)          (token com o mesmo nonce)
    servidor -> cliente  AUTH_OK(client_id | {sub, email, name})
                         ou AUTH_FAIL(motivo) e fecha a conexão

The server chooses the nonce and the messaging ``client_id``. The nonce binds
the ID Token to this connection (a token captured elsewhere fails), and the
server-assigned UUIDv4 keeps a user from impersonating another session's ID.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections import Counter
from dataclasses import dataclass, field

from asyncio import StreamReader, StreamWriter

from common.framing import recv_frame, send_frame
from common.oidc import GoogleIdTokenVerifier, IdTokenError, new_nonce
from common.protocol import AUTH, AUTH_CHALLENGE, AUTH_FAIL, AUTH_OK, encode_auth_ok

logger = logging.getLogger("tp4.auth")
DEFAULT_AUTH_TIMEOUT = 300.0


class AuthenticationError(ValueError):
    """Raised when a connection fails authentication or authorization."""


@dataclass(frozen=True)
class AuthenticatedUser:
    """Identity bound to one connection after AUTH_OK."""

    client_id: bytes  # UUIDv4 interno da sessão TP3
    google_sub: str
    email: str
    name: str
    expires_at: float  # exp do ID Token: a sessão é encerrada nesse instante


@dataclass
class AuthPolicy:
    """Authorization rules applied after the ID Token is valid (TP4 §3.4)."""

    allowed_domains: frozenset[str] = frozenset()  # vazio = qualquer domínio
    blocked_emails: frozenset[str] = frozenset()
    max_sessions_per_user: int = 2

    def __post_init__(self) -> None:
        self.allowed_domains = frozenset(d.lower().lstrip("@") for d in self.allowed_domains)
        self.blocked_emails = frozenset(e.lower() for e in self.blocked_emails)
        if self.max_sessions_per_user < 1:
            raise ValueError("max_sessions_per_user must be positive")

    def check(self, email: str) -> None:
        if email in self.blocked_emails:
            raise AuthenticationError("usuário bloqueado pela política do servidor")
        domain = email.rsplit("@", 1)[-1]
        if self.allowed_domains and domain not in self.allowed_domains:
            raise AuthenticationError(f"domínio {domain} não autorizado")


@dataclass
class Authenticator:
    """Run the AUTH exchange and enforce the per-user session quota."""

    verifier: GoogleIdTokenVerifier
    policy: AuthPolicy = field(default_factory=AuthPolicy)
    timeout: float = DEFAULT_AUTH_TIMEOUT
    _active: Counter = field(default_factory=Counter, init=False, repr=False)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False, repr=False)

    async def authenticate(
        self, reader: StreamReader, writer: StreamWriter, peer: object = None
    ) -> AuthenticatedUser:
        """Authenticate one connection; on failure send AUTH_FAIL and raise."""
        nonce = new_nonce()
        await send_frame(writer, AUTH_CHALLENGE, nonce.encode("ascii"))
        try:
            try:
                # The user may be typing the password in the browser.
                message_type, payload = await asyncio.wait_for(recv_frame(reader), self.timeout)
            except asyncio.TimeoutError as exc:
                raise AuthenticationError("tempo esgotado aguardando o ID Token") from exc
            if message_type != AUTH:
                raise AuthenticationError("autenticação exigida: envie o ID Token antes do HELLO")
            try:
                id_token = payload.decode("ascii")
            except UnicodeDecodeError as exc:
                raise AuthenticationError("ID Token malformado") from exc

            try:
                # JWKS download is blocking I/O; keep the event loop free.
                identity = await asyncio.to_thread(self.verifier.verify, id_token, nonce)
            except IdTokenError as exc:
                raise AuthenticationError(str(exc)) from exc
            self.policy.check(identity.email)

            async with self._lock:
                if self._active[identity.google_sub] >= self.policy.max_sessions_per_user:
                    raise AuthenticationError("limite de conexões simultâneas por usuário atingido")
                self._active[identity.google_sub] += 1
        except AuthenticationError as exc:
            logger.warning("autenticação rejeitada (%s): peer=%s", exc, peer)
            try:
                await send_frame(writer, AUTH_FAIL, str(exc).encode("utf-8"))
            except (ConnectionError, OSError):
                pass
            raise

        user = AuthenticatedUser(
            client_id=uuid.uuid4().bytes,
            google_sub=identity.google_sub,
            email=identity.email,
            name=identity.name,
            expires_at=identity.expires_at,
        )
        await send_frame(
            writer,
            AUTH_OK,
            encode_auth_ok(user.client_id, user.google_sub, user.email, user.name),
        )
        logger.info(
            "usuário autenticado: email=%s sub=%s client_id=%s",
            user.email,
            user.google_sub,
            user.client_id.hex(),
        )
        return user

    async def release(self, user: AuthenticatedUser) -> None:
        """Free the user's quota slot when the connection ends."""
        async with self._lock:
            self._active[user.google_sub] -= 1
            if self._active[user.google_sub] <= 0:
                del self._active[user.google_sub]

    def active_sessions(self, google_sub: str) -> int:
        return self._active.get(google_sub, 0)
