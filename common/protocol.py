"""Wire message types and encoders for the TP4 protocol (TP3 + TLS + OIDC)."""

from __future__ import annotations

import hashlib
import json

HELLO = 0x01
SERVER_HELLO = 0x02
PEER_INFO = 0x03
PEER_LEFT = 0x04
E2E = 0x05
ERROR = 0x06
REGISTERED = 0x07
# TP4: autenticação OIDC, trocada dentro do túnel TLS antes do HELLO do TP3.
AUTH_CHALLENGE = 0x08  # servidor -> cliente: nonce OIDC desta conexão
AUTH = 0x09            # cliente -> servidor: ID Token (JWT) do Google
AUTH_OK = 0x0A         # servidor -> cliente: client_id atribuído + identidade
AUTH_FAIL = 0x0B       # servidor -> cliente: motivo da rejeição (e fecha)

CLIENT_ID_LENGTH = 16
X25519_PUBLIC_KEY_LENGTH = 32
SERVER_SALT_LENGTH = 16
MAX_EMAIL_LENGTH = 254
_U16_MAX = (1 << 16) - 1


def encode_hello(client_id: bytes, pk_client: bytes) -> bytes:
    """Encode HELLO payload as ``client_id | pk_client``."""
    _require_length("client_id", client_id, CLIENT_ID_LENGTH)
    _require_length("pk_client", pk_client, X25519_PUBLIC_KEY_LENGTH)
    return client_id + pk_client


def decode_hello(payload: bytes) -> tuple[bytes, bytes]:
    """Decode a HELLO payload, requiring its exact 48-byte size."""
    if not isinstance(payload, bytes):
        raise TypeError("HELLO payload must be bytes")
    expected_length = CLIENT_ID_LENGTH + X25519_PUBLIC_KEY_LENGTH
    if len(payload) != expected_length:
        raise ValueError(f"HELLO payload must be exactly {expected_length} bytes")
    return payload[:CLIENT_ID_LENGTH], payload[CLIENT_ID_LENGTH:]


def encode_server_hello(
    pk_server: bytes,
    salt_srv: bytes,
    signature: bytes,
    certificate_der: bytes,
) -> bytes:
    """Encode SERVER_HELLO fields with 16-bit big-endian variable lengths."""
    _require_length("pk_server", pk_server, X25519_PUBLIC_KEY_LENGTH)
    _require_length("salt_srv", salt_srv, SERVER_SALT_LENGTH)
    _require_bytes("signature", signature)
    _require_bytes("certificate_der", certificate_der)
    if not signature:
        raise ValueError("signature cannot be empty")
    if not certificate_der:
        raise ValueError("certificate cannot be empty")
    if len(signature) > _U16_MAX or len(certificate_der) > _U16_MAX:
        raise ValueError("signature and certificate lengths must fit in 2 bytes")

    return (
        pk_server
        + salt_srv
        + len(signature).to_bytes(2, "big")
        + signature
        + len(certificate_der).to_bytes(2, "big")
        + certificate_der
    )


def decode_server_hello(payload: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """Decode and validate the variable-length SERVER_HELLO payload."""
    if not isinstance(payload, bytes):
        raise TypeError("SERVER_HELLO payload must be bytes")
    fixed_length = X25519_PUBLIC_KEY_LENGTH + SERVER_SALT_LENGTH
    if len(payload) < fixed_length + 4:
        raise ValueError("SERVER_HELLO payload is truncated")

    offset = 0
    pk_server = payload[offset : offset + X25519_PUBLIC_KEY_LENGTH]
    offset += X25519_PUBLIC_KEY_LENGTH
    salt_srv = payload[offset : offset + SERVER_SALT_LENGTH]
    offset += SERVER_SALT_LENGTH

    signature_length = int.from_bytes(payload[offset : offset + 2], "big")
    offset += 2
    if signature_length == 0 or offset + signature_length + 2 > len(payload):
        raise ValueError("SERVER_HELLO signature length is invalid")
    signature = payload[offset : offset + signature_length]
    offset += signature_length

    certificate_length = int.from_bytes(payload[offset : offset + 2], "big")
    offset += 2
    if certificate_length == 0 or offset + certificate_length != len(payload):
        raise ValueError("SERVER_HELLO certificate length is invalid")
    certificate_der = payload[offset:]
    return pk_server, salt_srv, signature, certificate_der


def handshake_digest(
    pk_server: bytes,
    pk_client: bytes,
    client_id: bytes,
    salt_srv: bytes,
) -> bytes:
    """Hash the ordered handshake transcript that the server signs."""
    _require_length("pk_server", pk_server, X25519_PUBLIC_KEY_LENGTH)
    _require_length("pk_client", pk_client, X25519_PUBLIC_KEY_LENGTH)
    _require_length("client_id", client_id, CLIENT_ID_LENGTH)
    _require_length("salt_srv", salt_srv, SERVER_SALT_LENGTH)
    return hashlib.sha256(pk_server + pk_client + client_id + salt_srv).digest()


def encode_peer_info(
    client_id: bytes, public_key: bytes, salt_srv: bytes, email: str = ""
) -> bytes:
    """Encode the rendezvous payload: id | X25519 key | salt | email (UTF-8).

    TP4 appends the peer's verified Google e-mail so users can address peers
    by identity. The first 64 bytes keep exactly the TP3 layout.
    """
    _require_length("client_id", client_id, CLIENT_ID_LENGTH)
    _require_length("public_key", public_key, X25519_PUBLIC_KEY_LENGTH)
    _require_length("salt_srv", salt_srv, SERVER_SALT_LENGTH)
    email_bytes = _encode_email(email)
    return client_id + public_key + salt_srv + email_bytes


def decode_peer_info(payload: bytes) -> tuple[bytes, bytes, bytes, str]:
    """Decode a PEER_INFO plaintext: 64 fixed bytes followed by the e-mail."""
    if not isinstance(payload, bytes):
        raise TypeError("PEER_INFO payload must be bytes")
    fixed = CLIENT_ID_LENGTH + X25519_PUBLIC_KEY_LENGTH + SERVER_SALT_LENGTH
    if not fixed <= len(payload) <= fixed + MAX_EMAIL_LENGTH:
        raise ValueError("PEER_INFO payload has an invalid length")
    email = payload[fixed:].decode("utf-8")
    return payload[:16], payload[16:48], payload[48:fixed], email


def encode_auth_ok(client_id: bytes, google_sub: str, email: str, name: str) -> bytes:
    """Encode AUTH_OK as ``client_id(16B) | JSON{sub, email, name}``."""
    _require_length("client_id", client_id, CLIENT_ID_LENGTH)
    identity = {"sub": google_sub, "email": email, "name": name}
    return client_id + json.dumps(identity, ensure_ascii=False).encode("utf-8")


def decode_auth_ok(payload: bytes) -> tuple[bytes, dict[str, str]]:
    """Decode AUTH_OK into the assigned client_id and the identity claims."""
    _require_bytes("AUTH_OK payload", payload)
    if len(payload) <= CLIENT_ID_LENGTH:
        raise ValueError("AUTH_OK payload is truncated")
    identity = json.loads(payload[CLIENT_ID_LENGTH:].decode("utf-8"))
    if not isinstance(identity, dict) or not all(
        isinstance(identity.get(key), str) for key in ("sub", "email", "name")
    ):
        raise ValueError("AUTH_OK identity is invalid")
    return payload[:CLIENT_ID_LENGTH], identity


def _encode_email(email: str) -> bytes:
    if not isinstance(email, str):
        raise TypeError("email must be str")
    encoded = email.encode("utf-8")
    if len(encoded) > MAX_EMAIL_LENGTH:
        raise ValueError(f"email must have at most {MAX_EMAIL_LENGTH} bytes")
    return encoded


def encode_peer_left(client_id: bytes) -> bytes:
    """Encode a PEER_LEFT plaintext containing one client identifier."""
    _require_length("client_id", client_id, CLIENT_ID_LENGTH)
    return client_id


def decode_peer_left(payload: bytes) -> bytes:
    """Decode a PEER_LEFT plaintext, requiring an exact 16-byte ID."""
    _require_length("client_id", payload, CLIENT_ID_LENGTH)
    return payload


def _require_length(name: str, value: bytes, expected: int) -> None:
    _require_bytes(name, value)
    if len(value) != expected:
        raise ValueError(f"{name} must be exactly {expected} bytes")


def _require_bytes(name: str, value: bytes) -> None:
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes")
