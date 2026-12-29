"""Surya: one client for both gateways, and Run: everything an agent does inside one run."""

from __future__ import annotations

import contextlib
import json
import os
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from ._http import Request, Response, Transport, UrllibTransport, require_https
from .errors import RunHalted, SuryaError, Unauthenticated, from_http
from .run import AGENT_HEADER, RUN_HEADER, Run
from .tokens import ClientCredentials, TokenProvider, provider

__all__ = ["AGENT_HEADER", "LAUNCHED_BY_HEADER", "RUN_HEADER", "Surya"]

LAUNCHED_BY_HEADER = "X-Surya-Launched-By"


class Surya:
    """A client of surya-gw (models) and surya-agentgw (runs, tools, approvals).

    Every check happens in the gateways (P1); the SDK only carries the context they need and
    turns their answers into the exceptions of `surya_sdk.errors`.
    """

    def __init__(
        self,
        *,
        gw_url: str,
        agentgw_url: str,
        token: str | Callable[[], str] | TokenProvider,
        agent: str | None = None,
        ca_bundle: str | None = None,
        transport: Transport | None = None,
        timeout: float = 60.0,
    ) -> None:
        self.gw_url, self.agentgw_url = require_https(gw_url), require_https(agentgw_url)
        self.agent = agent
        self.timeout = timeout
        self._transport = transport or UrllibTransport(ca_bundle)
        self._tokens = provider(token)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None, **overrides: Any) -> Surya:
        """SURYA_GW_URL, SURYA_AGENTGW_URL, SURYA_AGENT, SURYA_CA_BUNDLE, and either SURYA_TOKEN or
        SURYA_TOKEN_URL + SURYA_CLIENT_ID + SURYA_CLIENT_SECRET (client credentials)."""
        e = os.environ if env is None else env
        kw: dict[str, Any] = {
            "gw_url": e.get("SURYA_GW_URL", ""),
            "agentgw_url": e.get("SURYA_AGENTGW_URL", ""),
            "agent": e.get("SURYA_AGENT") or None,
            "ca_bundle": e.get("SURYA_CA_BUNDLE") or None,
        } | overrides
        if "transport" not in kw:
            kw["transport"] = UrllibTransport(kw.get("ca_bundle"))
        if "token" not in kw:
            if e.get("SURYA_TOKEN_URL"):
                kw["token"] = ClientCredentials(
                    e["SURYA_TOKEN_URL"],
                    e.get("SURYA_CLIENT_ID", ""),
                    e.get("SURYA_CLIENT_SECRET", ""),
                    transport=kw["transport"],
                    scope=e.get("SURYA_TOKEN_SCOPE") or None,
                )
            elif e.get("SURYA_TOKEN"):
                kw["token"] = e["SURYA_TOKEN"]
            else:
                raise ValueError("set SURYA_TOKEN, or SURYA_TOKEN_URL with SURYA_CLIENT_ID and SURYA_CLIENT_SECRET")
        return cls(**kw)

    def token(self) -> str:
        """The current bearer token, e.g. for an OpenAI-compatible client of your own."""
        return self._tokens.token()

    def send(
        self,
        method: str,
        url: str,
        body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> Response:
        """One authenticated request. A 401 refreshes the token once and retries; a second 401 raises."""
        for _ in (1, 2):
            h = {"Authorization": "Bearer " + self._tokens.token()} | dict(headers or {})
            resp = self._transport(Request(method, url, h, body, timeout or self.timeout))
            if resp.status != 401:
                return resp
            self._tokens.invalidate()
        raise Unauthenticated("the gateway refused the token", status=401)

    def rest(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """A JSON request to surya-agentgw's REST API; non-2xx answers raise."""
        h = {"Content-Type": "application/json", "Accept": "application/json"} | dict(headers or {})
        data = None if body is None else json.dumps(body, separators=(",", ":")).encode()
        resp = self.send(method, self.agentgw_url + path, data, h, timeout)
        if not 200 <= resp.status < 300:
            raise from_http(resp.status, resp.body)
        try:
            doc = json.loads(resp.body)
        except (ValueError, UnicodeDecodeError) as err:
            raise SuryaError("the gateway's answer is not JSON", status=resp.status) from err
        if not isinstance(doc, dict):
            raise SuryaError("the gateway's answer is not a JSON object", status=resp.status)
        return doc

    def start_run(
        self,
        agent: str | None = None,
        *,
        version: str | None = None,
        launch: str | None = None,
        ticket: str | None = None,
        goal: str | None = None,
        launched_by: str | None = None,
    ) -> Run:
        """Registers a client run (POST /v1/runs). A registered agent's name comes from its login,
        so agent may be left out. launched_by proves which person started it: a
        launch token of theirs, issued for the gateway's launch audience (`oidc.launch_audience`) only.
        Never pass a token that works as their login: the gateway refuses it."""
        body = {
            k: v
            for k, v in {
                "agent": agent or self.agent,
                "version": version,
                "launch": launch,
                "ticket": ticket,
                "goal": goal,
            }.items()
            if v
        }
        headers = {LAUNCHED_BY_HEADER: launched_by} if launched_by else None
        doc = self.rest("POST", "/v1/runs", body, headers)
        run_id, name = doc.get("run_id"), doc.get("agent")
        if not isinstance(run_id, str) or not run_id or not isinstance(name, str):
            raise SuryaError("POST /v1/runs answered without a run id")
        return Run(self, run_id, name, str(doc.get("state", "")), str(doc.get("started_at", "")))

    @contextmanager
    def run(self, agent: str | None = None, **kw: Any) -> Iterator[Run]:
        """A run that is finished on exit: completed, or failed if the block raised. A halted run
        is not finished: the gateway already ended it, and the RunHalted error goes on."""
        r = self.start_run(agent, **kw)
        try:
            yield r
        except RunHalted:
            raise
        except BaseException:
            if r.halted is None:
                with contextlib.suppress(SuryaError):  # the block's own error matters more
                    r.finish("failed")
            raise
        if r.halted is None:
            r.finish("completed")
