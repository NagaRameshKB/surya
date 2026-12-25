import ssl
import urllib.error

import pytest

from surya_sdk import Request, Unavailable, _http


def test_https_only():
    for url in ("http://gw", "gw", "https://", "ftp://x"):
        with pytest.raises(ValueError, match="https"):
            _http.require_https(url)
    assert _http.require_https("https://gw:8443/") == "https://gw:8443"


def test_tls_context_is_strict():
    ctx = _http.tls_context()
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED


def test_no_verify_off_switch():
    # There is no way to turn verification off: neither the transport nor the client takes one.
    import inspect

    from surya_sdk import Surya

    for fn in (_http.UrllibTransport.__init__, Surya.__init__, _http.tls_context):
        params = inspect.signature(fn).parameters
        assert not {"verify", "insecure", "verify_ssl"} & set(params)


class _Resp:
    def __init__(self, status, body):
        self.status, self._body, self.headers = status, body, {"X": "1"}

    def read(self, n):
        return self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_transport(monkeypatch):
    t = _http.UrllibTransport()
    seen = {}

    def opener(req, timeout):
        seen["req"], seen["timeout"] = req, timeout
        return _Resp(200, b"ok")

    monkeypatch.setattr(t, "_open", opener)
    r = t(Request("POST", "https://gw/x", {"A": "b"}, b"{}", 5))
    assert (r.status, r.body) == (200, b"ok")
    assert seen["timeout"] == 5 and seen["req"].get_method() == "POST"
    with pytest.raises(ValueError):
        t(Request("GET", "http://gw/x"))

    def http_error(req, timeout):
        import io

        raise urllib.error.HTTPError(req.full_url, 503, "x", {"Y": "2"}, io.BytesIO(b"down"))  # type: ignore[arg-type]

    monkeypatch.setattr(t, "_open", http_error)
    r = t(Request("GET", "https://gw/x"))
    assert (r.status, r.body) == (503, b"down")

    def refused(req, timeout):
        raise urllib.error.URLError("refused")

    monkeypatch.setattr(t, "_open", refused)
    with pytest.raises(Unavailable, match="gw"):
        t(Request("GET", "https://gw/x"))

    monkeypatch.setattr(t, "_open", lambda req, timeout: _Resp(200, b"x" * (_http.MAX_RESPONSE + 1)))
    with pytest.raises(Unavailable, match="too large"):
        t(Request("GET", "https://gw/x"))


def test_redirects_are_not_followed():
    h = _http._NoRedirect()
    assert h.redirect_request(None, None, 302, "Found", {}, "https://elsewhere/") is None
