"""Where the SDK's bearer token comes from: a fixed token, a callable, or OAuth2 client credentials."""

from __future__ import annotations

import base64
import json
import threading
import time
import urllib.parse
from collections.abc import Callable
from typing import Protocol, runtime_checkable

from ._http import Request, Transport, require_https
from .errors import Unauthenticated, from_http


@runtime_checkable
class TokenProvider(Protocol):
    def token(self) -> str: ...

    def invalidate(self) -> None:
        """Forget a cached token after the gateway refused it (401)."""


class StaticToken:
    def __init__(self, token: str) -> None:
        if not token:
            raise ValueError("empty token")
        self._token = token

    def token(self) -> str:
        return self._token

    def invalidate(self) -> None:
        pass


class CallableToken:
    """Asks fn for a token on every request; fn does its own caching."""

    def __init__(self, fn: Callable[[], str]) -> None:
        self._fn = fn

    def token(self) -> str:
        t = self._fn()
        if not t:
            raise Unauthenticated("the token provider returned no token")
        return t

    def invalidate(self) -> None:
        pass


class ClientCredentials:
    """OAuth2 client credentials (RFC 6749, 4.4) with client_secret_basic. The token is cached
    and fetched again `early` seconds before it expires, or after a 401."""

    def __init__(
        self,
        token_url: str,
        client_id: str,
        client_secret: str,
        *,
        transport: Transport,
        scope: str | None = None,
        early: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._url = require_https(token_url)
        basic = base64.b64encode(
            f"{urllib.parse.quote(client_id, safe='')}:{urllib.parse.quote(client_secret, safe='')}".encode()
        )
        self._auth = "Basic " + basic.decode()
        self._form = {"grant_type": "client_credentials"} | ({"scope": scope} if scope else {})
        self._transport, self._early, self._clock = transport, early, clock
        self._lock = threading.Lock()
        self._token, self._until = "", 0.0

    def token(self) -> str:
        with self._lock:
            if self._token and self._clock() < self._until:
                return self._token
            resp = self._transport(
                Request(
                    "POST",
                    self._url,
                    {"Authorization": self._auth, "Content-Type": "application/x-www-form-urlencoded"},
                    urllib.parse.urlencode(self._form).encode(),
                    30.0,
                )
            )
            if resp.status != 200:
                err = from_http(resp.status, resp.body)
                if resp.status in (400, 401):  # invalid_client, invalid_grant, ...
                    raise Unauthenticated(f"token endpoint refused the client: {_oauth_error(resp.body)}") from err
                raise err
            try:
                doc = json.loads(resp.body)
                token, ttl = doc["access_token"], float(doc.get("expires_in", 300))
            except (ValueError, KeyError, TypeError) as e:
                raise Unauthenticated("token endpoint answered without an access token") from e
            if not isinstance(token, str) or not token:
                raise Unauthenticated("token endpoint answered without an access token")
            self._token, self._until = token, self._clock() + max(ttl - self._early, 0.0)
            return token

    def invalidate(self) -> None:
        with self._lock:
            self._token, self._until = "", 0.0


def _oauth_error(body: bytes) -> str:
    """The RFC 6749 error code of a token endpoint's answer, never its free text."""
    try:
        doc = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return "refused"
    code = doc.get("error") if isinstance(doc, dict) else None
    return code if isinstance(code, str) and code.isascii() and len(code) <= 64 else "refused"


def provider(token: str | Callable[[], str] | TokenProvider) -> TokenProvider:
    if isinstance(token, str):
        return StaticToken(token)
    if isinstance(token, TokenProvider):
        return token
    if callable(token):
        return CallableToken(token)
    raise TypeError("token must be a string, a callable or a TokenProvider")
