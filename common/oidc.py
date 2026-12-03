"""OpenID Connect (Google) helpers: ID Token validation and PKCE.

Note on names: ``audience``/``google_client_id`` is the identifier of the
*application* registered in Google Cloud. The messaging ``client_id`` is the
16-byte UUIDv4 of a TP3 session. They are unrelated values.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import jwt
from jwt import PyJWKClient

GOOGLE_ISSUERS = ("accounts.google.com", "https://accounts.google.com")
GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
GOOGLE_AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
OIDC_SCOPES = "openid email profile"

# A token older than this is refused even if ``exp`` is still in the future.
DEFAULT_MAX_TOKEN_AGE = 10 * 60
# Tolerated clock difference between this machine and Google.
DEFAULT_LEEWAY = 60
MAX_ID_TOKEN_LENGTH = 4096


class IdTokenError(ValueError):
    """Raised when an ID Token fails any validation step (message = reason)."""


@dataclass(frozen=True)
class GoogleIdentity:
    """Claims the server trusts after a complete ID Token validation."""

    google_sub: str
    email: str
    name: str
    issued_at: int
    expires_at: int  # exp: a sessão do servidor termina aqui


def load_google_client_config(path: str | Path) -> tuple[str, str | None]:
    """Read ``client_id``/``client_secret`` from Google's downloaded JSON file."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    section = data.get("installed") or data.get("web") or data
    client_id = section.get("client_id")
    if not isinstance(client_id, str) or not client_id:
        raise ValueError("arquivo de credenciais do Google sem client_id")
    return client_id, section.get("client_secret")


class GoogleIdTokenVerifier:
    """Validate Google ID Tokens exactly as required by TP4 §3.2 / §6.2.

    Steps, in order:
      1. signature (RS256) with the key from Google's JWKS selected by ``kid``;
      2. ``exp`` (not expired), ``iat`` (present, not in the future, not older
         than ``max_token_age``);
      3. ``iss`` is ``accounts.google.com`` or ``https://accounts.google.com``;
      4. ``aud`` equals the Google application's client_id;
      5. ``nonce`` equals the challenge this server issued for the connection;
      6. ``email_verified`` is true before the e-mail is trusted.

    ``jwks_client`` only needs ``get_signing_key_from_jwt(token).key``; tests
    inject a fake identity provider through it.
    """

    def __init__(
        self,
        audience: str,
        jwks_client: object | None = None,
        *,
        max_token_age: int = DEFAULT_MAX_TOKEN_AGE,
        leeway: int = DEFAULT_LEEWAY,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not audience:
            raise ValueError("audience (Google client_id) is required")
        self.audience = audience
        # PyJWKClient caches the JWKS (Google rotates keys; unknown kid refetches).
        self.jwks_client = jwks_client or PyJWKClient(GOOGLE_JWKS_URL, cache_keys=True, timeout=10)
        self.max_token_age = max_token_age
        self.leeway = leeway
        self.clock = clock

    def verify(self, id_token: str, expected_nonce: str) -> GoogleIdentity:
        if not isinstance(id_token, str) or not id_token:
            raise IdTokenError("ID Token ausente")
        if len(id_token) > MAX_ID_TOKEN_LENGTH:
            raise IdTokenError("ID Token grande demais")

        # 1. Signature: the JWKS key is chosen by the header's ``kid``. Only
        # RS256 is accepted, which blocks ``alg=none`` and algorithm confusion.
        try:
            signing_key = self.jwks_client.get_signing_key_from_jwt(id_token).key
        except jwt.PyJWKClientConnectionError as exc:
            raise IdTokenError("não foi possível obter as chaves públicas do Google (JWKS)") from exc
        except jwt.PyJWKClientError as exc:
            raise IdTokenError("chave de assinatura desconhecida (kid fora do JWKS)") from exc
        except jwt.DecodeError as exc:
            raise IdTokenError("ID Token malformado") from exc

        now = self.clock()
        try:
            claims = jwt.decode(
                id_token,
                signing_key,
                algorithms=["RS256"],
                audience=self.audience,  # 4. aud
                options={
                    "require": ["iss", "aud", "exp", "iat", "sub"],
                    "verify_iss": False,  # checked below against two values
                },
                leeway=self.leeway,
            )
        except jwt.ExpiredSignatureError as exc:
            raise IdTokenError("ID Token expirado (exp)") from exc
        except jwt.InvalidAudienceError as exc:
            raise IdTokenError("audiência inválida (aud)") from exc
        except jwt.InvalidSignatureError as exc:
            raise IdTokenError("assinatura do ID Token inválida") from exc
        except jwt.MissingRequiredClaimError as exc:
            raise IdTokenError(f"claim obrigatória ausente ({exc.claim})") from exc
        except jwt.ImmatureSignatureError as exc:
            raise IdTokenError("ID Token emitido no futuro (iat)") from exc
        except jwt.InvalidTokenError as exc:
            raise IdTokenError("ID Token inválido") from exc

        # PyJWT validates the time *relative to now*; we also bound the age.
        iat = claims["iat"]
        if not isinstance(iat, (int, float)) or iat > now + self.leeway:
            raise IdTokenError("ID Token emitido no futuro (iat)")
        if now - iat > self.max_token_age:
            raise IdTokenError("ID Token antigo demais (iat)")

        # 3. Issuer.
        if claims["iss"] not in GOOGLE_ISSUERS:
            raise IdTokenError("emissor inválido (iss)")

        # 5. Nonce binds the token to this TLS connection (anti token replay).
        nonce = claims.get("nonce")
        if not isinstance(nonce, str) or not hmac.compare_digest(nonce, expected_nonce):
            raise IdTokenError("nonce não confere (token de outra sessão/replay)")

        # 6. E-mail is only trusted when Google says it was verified.
        email = claims.get("email")
        if not isinstance(email, str) or not email:
            raise IdTokenError("claim email ausente (escopo email não autorizado)")
        if claims.get("email_verified") not in (True, "true"):
            raise IdTokenError("e-mail não verificado pelo Google (email_verified)")

        sub = claims["sub"]
        if not isinstance(sub, str) or not sub:
            raise IdTokenError("claim sub inválida")
        name = claims.get("name") if isinstance(claims.get("name"), str) else ""
        return GoogleIdentity(
            google_sub=sub, email=email.lower(), name=name, issued_at=int(iat), expires_at=int(claims["exp"])
        )


def unverified_claims(id_token: str) -> dict:
    """Read claims without checking the signature (client display only).

    The client received the token directly from Google's token endpoint over
    HTTPS; the server is the party that must do the full validation.
    """
    return jwt.decode(id_token, options={"verify_signature": False})


def new_nonce() -> str:
    """Random, URL-safe OIDC nonce (256 bits)."""
    return secrets.token_urlsafe(32)


def make_pkce_pair() -> tuple[str, str]:
    """Return ``(code_verifier, code_challenge)`` for PKCE with S256 (RFC 7636)."""
    code_verifier = secrets.token_urlsafe(64)  # 86 chars, within 43..128
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return code_verifier, code_challenge
