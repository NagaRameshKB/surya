import base64
import urllib.parse

import pytest

from surya_sdk import CallableToken, ClientCredentials, Response, StaticToken, Unauthenticated, Unavailable, tokens

from .conftest import Fake, jsonr

URL = "https://idp.test/token"


def test_static_and_callable():
    assert StaticToken("a").token() == "a"
    StaticToken("a").invalidate()
    with pytest.raises(ValueError):
        StaticToken("")
    n = iter(["x", "y"])
    c = CallableToken(lambda: next(n))
    assert (c.token(), c.token()) == ("x", "y")
    c.invalidate()
    with pytest.raises(Unauthenticated):
        CallableToken(lambda: "").token()
    assert isinstance(tokens.provider("t"), StaticToken)
    assert isinstance(tokens.provider(lambda: "t"), CallableToken)
    s = StaticToken("t")
    assert tokens.provider(s) is s
    with pytest.raises(TypeError):
        tokens.provider(3)  # type: ignore[arg-type]


def test_client_credentials_cache_refresh():
    f, now = Fake(), [0.0]
    issued = iter(["t1", "t2", "t3"])
    f.on("POST", URL, lambda r: jsonr(200, {"access_token": next(issued), "expires_in": 300}))
    cc = ClientCredentials(URL, "agent ops", "s:cret", transport=f, scope="openid", clock=lambda: now[0])
    assert cc.token() == "t1" and cc.token() == "t1" and len(f.seen) == 1
    req = f.seen[0]
    user, _, pw = base64.b64decode(req.headers["Authorization"].split()[1]).decode().partition(":")
    assert (urllib.parse.unquote(user), urllib.parse.unquote(pw)) == ("agent ops", "s:cret")
    assert urllib.parse.parse_qs((req.body or b"").decode()) == {
        "grant_type": ["client_credentials"],
        "scope": ["openid"],
    }
    now[0] = 241  # refreshed 60 s early
    assert cc.token() == "t2"
    cc.invalidate()
    assert cc.token() == "t3"


@pytest.mark.parametrize(
    ("status", "body", "match"),
    [
        (401, {"error": "invalid_client", "error_description": "<script>"}, "invalid_client"),
        (400, {"error": "x" * 100}, "refused"),
        (400, "nope", "refused"),
        (200, {"token_type": "bearer"}, "without an access token"),
        (200, {"access_token": ""}, "without an access token"),
        (200, "nope", "without an access token"),
    ],
)
def test_client_credentials_refused(status, body, match):
    f = Fake()
    f.on("POST", URL, lambda r: Response(status, body.encode()) if isinstance(body, str) else jsonr(status, body))
    with pytest.raises(Unauthenticated, match=match) as ei:
        ClientCredentials(URL, "a", "b", transport=f).token()
    assert "<script>" not in str(ei.value)


def test_client_credentials_outage():
    f = Fake()
    f.on("POST", URL, lambda r: jsonr(503, {}))
    with pytest.raises(Unavailable):
        ClientCredentials(URL, "a", "b", transport=f).token()
    with pytest.raises(ValueError):
        ClientCredentials("http://idp/token", "a", "b", transport=f)
