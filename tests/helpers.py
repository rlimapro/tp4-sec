"""Shared test doubles: in-memory streams and a fake Google identity provider."""

from __future__ import annotations

import asyncio
import datetime
import time
from dataclasses import dataclass

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from common.oidc import GoogleIdTokenVerifier
from server.auth import Authenticator, AuthPolicy

AUDIENCE = "tp4-test.apps.googleusercontent.com"


class MemoryWriter:
    """Connect two asyncio streams without opening a network socket."""

    def __init__(self, peer_reader):
        self.peer_reader = peer_reader
        self.data = bytearray()
        self.closed = False

    def write(self, data):
        self.data.extend(data)
        self.peer_reader.feed_data(data)

    async def drain(self):
        pass

    def get_extra_info(self, name):
        return ("memory", 0) if name == "peername" else None

    def close(self):
        if not self.closed:
            self.closed = True
            self.peer_reader.feed_eof()

    async def wait_closed(self):
        pass


def make_certificate(key, common_name: str = "tp4-test") -> bytes:
    """Self-signed DER certificate used as the TP3 pinned RSA certificate."""
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, common_name)])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.DER)


@dataclass
class _SigningKey:
    key: object


class FakeGoogle:
    """Plays Google: signs ID Tokens and answers JWKS lookups by ``kid``."""

    def __init__(self, kid: str = "google-test-key"):
        self.kid = kid
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    # Same interface PyJWKClient offers to GoogleIdTokenVerifier.
    def get_signing_key_from_jwt(self, token: str) -> _SigningKey:
        header = jwt.get_unverified_header(token)
        if header.get("kid") != self.kid:
            raise jwt.PyJWKClientError(f'Unable to find a signing key that matches: "{header.get("kid")}"')
        return _SigningKey(self.private_key.public_key())

    def issue(
        self,
        nonce: str | None,
        *,
        email: str = "alice@example.com",
        sub: str | None = None,
        name: str = "Alice",
        key=None,
        kid: str | None = None,
        **overrides,
    ) -> str:
        now = int(time.time())
        claims = {
            "iss": "https://accounts.google.com",
            "aud": AUDIENCE,
            "sub": sub or f"sub-{email}",
            "email": email,
            "email_verified": True,
            "name": name,
            "iat": now,
            "exp": now + 3600,
        }
        if nonce is not None:
            claims["nonce"] = nonce
        claims.update(overrides)
        claims = {k: v for k, v in claims.items() if v is not None}
        return jwt.encode(
            claims,
            key or self.private_key,
            algorithm="RS256",
            headers={"kid": kid or self.kid},
        )

    def provider(self, **claims):
        """Token provider for ``authenticate_client`` (the "browser login")."""

        async def provide(nonce: str) -> str:
            return self.issue(nonce, **claims)

        return provide

    def verifier(self, **kwargs) -> GoogleIdTokenVerifier:
        return GoogleIdTokenVerifier(AUDIENCE, jwks_client=self, **kwargs)

    def authenticator(self, policy: AuthPolicy | None = None, **kwargs) -> Authenticator:
        return Authenticator(self.verifier(), policy or AuthPolicy(), **kwargs)


async def drain_task(task: asyncio.Task) -> None:
    if not task.done():
        await task
