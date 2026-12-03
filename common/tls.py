"""TLS 1.3 contexts for the client-server transport channel (TP4).

The TLS tunnel protects the TCP connection; everything from TP3 (HELLO,
SERVER_HELLO, admin channel, E2E frames) and the new OIDC frames travel inside
it. TLS is only the transport layer: the E2E keys are still derived by the
clients and the server keeps relaying opaque bytes.
"""

from __future__ import annotations

import ssl
from pathlib import Path

# TLS 1.3 only defines AEAD cipher suites. Python cannot restrict the TLS 1.3
# list through ``set_ciphers`` (that call only affects TLS <= 1.2), so we rely
# on OpenSSL's TLS 1.3 defaults: TLS_AES_256_GCM_SHA384,
# TLS_CHACHA20_POLY1305_SHA256 and TLS_AES_128_GCM_SHA256 — all AEAD.
TLS_MINIMUM_VERSION = ssl.TLSVersion.TLSv1_3


def server_ssl_context(
    certificate_chain_path: str | Path,
    private_key_path: str | Path,
) -> ssl.SSLContext:
    """Build the server context from Let's Encrypt's ``fullchain.pem``/``privkey.pem``.

    ``fullchain.pem`` must contain the leaf certificate followed by the
    intermediate certificate, so that the client can build the chain up to the
    root it already trusts (for our certificate: leaf -> YE2 -> Root YE ->
    ISRG Root X2, a root present in the system store).
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = TLS_MINIMUM_VERSION
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(str(certificate_chain_path), str(private_key_path))
    # No session tickets: each connection performs a full (EC)DHE handshake.
    context.options |= ssl.OP_NO_TICKET
    return context


def client_ssl_context(cafile: str | Path | None = None) -> ssl.SSLContext:
    """Build a client context that verifies the chain and the server hostname.

    By default it uses the operating system trust store, which already contains
    the Let's Encrypt roots. ``cafile`` exists only for development/tests with a
    local CA (``scripts/gen_dev_tls.py``); it replaces the system store and does
    not disable any verification.
    """
    context = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH,
        cafile=str(cafile) if cafile is not None else None,
    )
    context.minimum_version = TLS_MINIMUM_VERSION
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    # create_default_context already sets these; keep them explicit for the
    # presentation: chain validation + hostname verification are mandatory.
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def describe_tls(writer) -> str:
    """Return ``version · cipher`` of an established TLS connection for display."""
    ssl_object = writer.get_extra_info("ssl_object")
    if ssl_object is None:
        return "sem TLS"
    cipher_name, _protocol, bits = ssl_object.cipher()
    return f"{ssl_object.version()} · {cipher_name} ({bits} bits)"
