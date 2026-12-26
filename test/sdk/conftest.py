"""surya-sdk and surya-langgraph against a running quick start (make test-sdk-int).

The quick start's gateways run post_quantum_tls: required, so these tests also prove that the
Python client negotiates hybrid ML-KEM key exchange (OpenSSL 3.5 or later) with both gateways.
Tokens come from `deploy/quickstart/quickstart.sh token <user>`; the Makefile target sets them.
"""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest
from surya_langgraph import Governed
from surya_sdk import Surya

CA = os.path.join(os.path.dirname(__file__), "../../deploy/compose/.quickstart/pki/ca.crt")


def env(name: str) -> str:
    v = os.environ.get(name, "")
    if not v:
        pytest.fail(f"{name} is not set: run `make test-sdk-int` with the quick start up")
    return v


def client(token: str, agent: str | None = None) -> Surya:
    return Surya(
        gw_url=os.environ.get("SURYA_GW_URL", "https://localhost:8080"),
        agentgw_url=os.environ.get("SURYA_AGENTGW_URL", "https://localhost:8444"),
        token=token,
        agent=agent,
        ca_bundle=os.environ.get("SURYA_CA_BUNDLE", CA),
    )


# The quick start's agent for outside clients (deploy/quickstart/pack-extra): its signed prompt
# is what surya-gw puts first in every model call of these runs.
AGENT = "sdk-hello"


@pytest.fixture
def agent_name() -> str:
    return AGENT


@pytest.fixture
def surya(agent_name: str) -> Surya:
    return client(env("SURYA_TOKEN"), agent_name)


@pytest.fixture
def approver() -> Surya:
    return client(env("SURYA_TEST_APPROVER_TOKEN"))


@pytest.fixture
def admin() -> Surya:
    return client(env("SURYA_TEST_ADMIN_TOKEN"))


@pytest.fixture
def gov(surya: Surya) -> Iterator[Governed]:
    yield Governed(surya, approval_timeout=30)
