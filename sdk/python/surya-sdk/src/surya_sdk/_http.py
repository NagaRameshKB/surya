"""The SDK's only network code: HTTPS with TLS 1.3 and certificate checks always on.

A transport is any callable from Request to Response, so tests (and apps with their own HTTP
stack) can replace it. The default one uses the standard library: no third-party dependency.
"""

from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from .errors import Unavailable

MAX_RESPONSE = 16 << 20  # bytes; a longer answer is refused, not truncated


@dataclass(frozen=True)
class Request:
    method: str
    url: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes | None = None
    timeout: float = 60.0


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)


Transport = Callable[[Request], Response]


def require_https(url: str) -> str:
    """url without a trailing slash, if it is an https URL; SURYA never speaks plain HTTP."""
    if not url.startswith("https://") or len(url) <= len("https://"):
        raise ValueError(f"SURYA URLs must use https: {url!r}")
    return url.rstrip("/")


def tls_context(ca_bundle: str | None = None) -> ssl.SSLContext:
    """TLS 1.3 only, hostname and certificate checked; ca_bundle adds a private CA, nothing more."""
    ctx = ssl.create_default_context(cafile=ca_bundle)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the bearer token to wherever it points: answer it as an error."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


class UrllibTransport:
    """The default transport (standard library)."""

    def __init__(self, ca_bundle: str | None = None) -> None:
        self._open = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=tls_context(ca_bundle)), _NoRedirect()
        ).open

    def __call__(self, req: Request) -> Response:
        require_https(req.url)
        r = urllib.request.Request(req.url, data=req.body, method=req.method, headers=dict(req.headers))  # noqa: S310 (https checked above)
        try:
            with self._open(r, timeout=req.timeout) as resp:
                return Response(resp.status, _read(resp), dict(resp.headers))
        except urllib.error.HTTPError as e:
            with e:
                return Response(e.code, _read(e), dict(e.headers or {}))
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise Unavailable(f"cannot reach {req.url.split('/')[2]}") from e


def _read(resp: object) -> bytes:
    body: bytes = resp.read(MAX_RESPONSE + 1)  # type: ignore[attr-defined]
    if len(body) > MAX_RESPONSE:
        raise Unavailable("answer too large")
    return body
