"""Google login for an installed (desktop) app: Authorization Code + PKCE.

Flow (RFC 8252 "loopback redirect" + RFC 7636 PKCE + OIDC):

1. generate ``code_verifier`` and ``code_challenge = BASE64URL(SHA256(verifier))``;
2. generate ``state`` (anti-CSRF); the ``nonce`` comes from the messaging
   server's AUTH_CHALLENGE, so the resulting ID Token is bound to that
   connection;
3. open a temporary HTTP listener on ``127.0.0.1:<random port>`` and open the
   browser at Google's authorization endpoint with
   ``scope=openid email profile``;
4. Google redirects the browser to the listener with ``code`` and ``state``;
5. exchange ``code`` + ``code_verifier`` for tokens at the token endpoint
   (HTTPS); keep only the ``id_token``.

For "Desktop app" clients Google still requires ``client_secret`` in step 5.
It is not confidential in an installed app; what protects the authorization
code from interception is PKCE.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import secrets
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from dataclasses import dataclass
from pathlib import Path

from common.oidc import (
    GOOGLE_AUTH_ENDPOINT,
    GOOGLE_TOKEN_ENDPOINT,
    OIDC_SCOPES,
    load_google_client_config,
    make_pkce_pair,
    unverified_claims,
)

# Shorter than the server's --auth-timeout (300 s), which starts counting at
# AUTH_CHALLENGE: the client gives up first, with a clear message.
LOGIN_TIMEOUT = 240


class GoogleLoginError(RuntimeError):
    """Raised when the browser login or the code exchange fails."""


@dataclass(frozen=True)
class GoogleOAuthConfig:
    client_id: str
    client_secret: str | None = None

    @classmethod
    def load(cls, credentials_path: str | None) -> "GoogleOAuthConfig":
        """Load from ``client_secret.json`` or GOOGLE_CLIENT_ID/GOOGLE_CLIENT_SECRET."""
        if credentials_path and Path(credentials_path).exists():
            client_id, client_secret = load_google_client_config(credentials_path)
            return cls(client_id, client_secret)
        client_id = os.environ.get("GOOGLE_CLIENT_ID")
        if not client_id:
            raise GoogleLoginError(
                "credenciais do Google não encontradas: use --google-credentials "
                "client_secret.json ou a variável GOOGLE_CLIENT_ID"
            )
        return cls(client_id, os.environ.get("GOOGLE_CLIENT_SECRET"))


def build_authorization_url(
    config: GoogleOAuthConfig,
    redirect_uri: str,
    state: str,
    nonce: str,
    code_challenge: str,
    login_hint: str | None = None,
) -> str:
    params = {
        "client_id": config.client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": OIDC_SCOPES,
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        # Lets each terminal pick a different Google account in the demo.
        "prompt": "select_account",
    }
    if login_hint:
        params["login_hint"] = login_hint
    return f"{GOOGLE_AUTH_ENDPOINT}?{urllib.parse.urlencode(params)}"


_PAGE = (
    "<!doctype html><meta charset='utf-8'><title>TP4</title>"
    "<body style='font-family:sans-serif;text-align:center;margin-top:15vh'>"
    "<h2>{title}</h2><p>{body}</p></body>"
)


class _RedirectCatcher:
    """One-shot loopback HTTP listener that captures ``code`` and ``state``."""

    def __init__(self) -> None:
        self.result: asyncio.Future[dict[str, str]] = asyncio.get_running_loop().create_future()

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            request_line = await asyncio.wait_for(reader.readline(), timeout=10)
            # Drain headers; the request has no body.
            while (await asyncio.wait_for(reader.readline(), timeout=10)) not in (b"\r\n", b"\n", b""):
                pass
            parts = request_line.decode("latin-1").split()
            if len(parts) < 2 or parts[0] != "GET":
                return
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(parts[1]).query)
            params = {key: values[0] for key, values in query.items()}
            if "code" not in params and "error" not in params:
                await self._respond(writer, 404, "Nada aqui", "")
                return
            if "error" in params:
                await self._respond(writer, 400, "Login cancelado", params["error"])
            else:
                await self._respond(
                    writer, 200, "Login concluído", "Pode fechar esta aba e voltar ao terminal."
                )
            if not self.result.done():
                self.result.set_result(params)
        except (asyncio.TimeoutError, ConnectionError, UnicodeError):
            pass
        finally:
            writer.close()

    @staticmethod
    async def _respond(writer: asyncio.StreamWriter, status: int, title: str, body: str) -> None:
        html = _PAGE.format(title=title, body=body).encode("utf-8")
        writer.write(
            f"HTTP/1.1 {status} OK\r\nContent-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(html)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + html
        )
        await writer.drain()


def _exchange_code(
    config: GoogleOAuthConfig, code: str, code_verifier: str, redirect_uri: str
) -> dict:
    """POST to Google's token endpoint (blocking; run in a thread)."""
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "code_verifier": code_verifier,
        "client_id": config.client_id,
        "redirect_uri": redirect_uri,
    }
    if config.client_secret:
        form["client_secret"] = config.client_secret
    request = urllib.request.Request(
        GOOGLE_TOKEN_ENDPOINT,
        data=urllib.parse.urlencode(form).encode("ascii"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise GoogleLoginError(f"troca do código falhou ({exc.code}): {detail}") from exc
    except urllib.error.URLError as exc:
        raise GoogleLoginError(f"não foi possível contatar o Google: {exc.reason}") from exc


async def google_login(
    config: GoogleOAuthConfig,
    nonce: str,
    *,
    open_browser: bool = True,
    login_hint: str | None = None,
    timeout: float = LOGIN_TIMEOUT,
    on_url=print,
) -> str:
    """Run Authorization Code + PKCE and return the Google ID Token (JWT).

    ``on_url`` is called with the authorization URL only when it is needed:
    with ``open_browser=False`` or when no browser could be opened.
    """
    code_verifier, code_challenge = make_pkce_pair()
    state = secrets.token_urlsafe(24)

    catcher = _RedirectCatcher()
    listener = await asyncio.start_server(catcher.handle, "127.0.0.1", 0)
    port = listener.sockets[0].getsockname()[1]
    redirect_uri = f"http://127.0.0.1:{port}"
    url = build_authorization_url(config, redirect_uri, state, nonce, code_challenge, login_hint)
    try:
        if not (open_browser and webbrowser.open(url)):
            on_url(url)
        try:
            params = await asyncio.wait_for(catcher.result, timeout=timeout)
        except asyncio.TimeoutError as exc:
            raise GoogleLoginError("tempo esgotado aguardando o login no navegador") from exc
    finally:
        listener.close()
        await listener.wait_closed()

    if "error" in params:
        raise GoogleLoginError(f"login recusado pelo Google: {params['error']}")
    if not hmac.compare_digest(params.get("state", ""), state):
        raise GoogleLoginError("state não confere (possível CSRF); login descartado")

    tokens = await asyncio.to_thread(
        _exchange_code, config, params["code"], code_verifier, redirect_uri
    )
    id_token = tokens.get("id_token")
    if not isinstance(id_token, str):
        raise GoogleLoginError("resposta do Google sem id_token (escopo openid ausente?)")
    # The client checks the nonce too; the server repeats the full validation.
    if unverified_claims(id_token).get("nonce") != nonce:
        raise GoogleLoginError("nonce do ID Token não confere com o desafio do servidor")
    return id_token
