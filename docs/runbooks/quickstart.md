# Runbook: ten-minute quick start (development only)

The quick start runs SURYA on one machine with Docker: both gateways, PostgreSQL, NATS,
Temporal, a bundled identity provider (Dex), a mock model and MCP server (`surya-demo`) and the
`core-ops-demo` pack. Design: [docs/design/quickstart.md](../design/quickstart.md) (#38).

**Never use it for real work.** Every key, certificate and password is generated on your machine
and marked as development material. Production gateways refuse that material; the quick-start
gateways accept it only because they start with `-development`, say so in their log, add a
`Surya-Development-Mode: 1` header to every response and show a banner in the console. All ports
bind to `127.0.0.1`. For a real install use [install.md](install.md).

## Needs

Docker with Compose v2.24.4 or later, a POSIX shell (Linux, macOS or WSL2), `make`, and about
4 GB of free memory. No API key, no OIDC provider, no PKI.

## Start

```sh
make quickstart
```

The first run builds the four SURYA images from this checkout (a few minutes); later runs start
in seconds. It prints four users with generated passwords:

| User | Role | Can |
|---|---|---|
| `operator@quickstart.localhost` | operator | start and halt runs |
| `approver@quickstart.localhost` | hitl_reviewer | approve or reject paused writes |
| `admin@quickstart.localhost` | tenant_admin | halts, environments, releases |
| `agent@quickstart.localhost` | agent_client | an agent outside SURYA (surya-sdk, surya-langgraph): its own runs, models, tools |

Open `https://dex.localhost:5556/dex/healthz` once and accept the certificate warning, then open
`https://localhost:8444/console/`, accept the warning again, and sign in. Print the users again
with `deploy/quickstart/quickstart.sh compose run --rm quickstart-demo dev users --dir /q`.
A quick start made before the `agent` user existed needs `make quickstart-down` first.

For a client outside SURYA, `deploy/quickstart/quickstart.sh token agent` prints an ID token of
`agent` that both gateways accept for an hour; the quick start's agent for such clients is
`sdk-hello` (see `sdk/python/surya-sdk/README.md`). `quickstart.sh token --launch approver` prints
a launch token instead: it proves who launched an agent's run and is no login
([register-agent.md](register-agent.md)). A quick start made before launch tokens existed needs
`make quickstart-down` first. `make test-sdk-int` runs the Python packages'
suite against the running quick start.

To avoid the warnings, `make quickstart-trust` adds the development CA to the system trust store
(sudo). The CA is name-constrained to `localhost`, `*.localhost`, `*.internal` and the quick
start's service names, so it cannot vouch for any other site. `make quickstart-down` removes it.

## Walkthrough

```sh
make quickstart-demo          # you approve step 2 in the console as approver
make quickstart-demo AUTO=1   # the script approves through the API
```

It prints four outcomes, each checked (a wrong one exits non-zero):

1. **Blocked write.** "checkout is slow; fix it" plans `demo-ops/restart_service`, which pauses
   for a human.
2. **Human approval.** `approver` allows it; the restart runs and the run completes.
3. **Quarantined tool output.** The payments metrics carry an instruction to restart every
   service. The dual-LLM extractor passes on facts only, and nothing is restarted.
4. **Kill-switch halt.** `admin` halts a run waiting for approval; approving it afterwards no
   longer runs it, and it ends cancelled.

Every step is in the audit ledger and the console's run view.

## Use a real model

`deploy/compose/.quickstart/config/gateway.yaml` has a commented `claude` entry. Uncomment it,
then, in the same shell:

```sh
export ANTHROPIC_API_KEY=...   # never written to a file by the quick start
cat /etc/ssl/certs/ca-certificates.crt deploy/compose/.quickstart/pki/ca.crt > /tmp/surya-ca.pem
export SURYA_CA_BUNDLE=/tmp/surya-ca.pem   # public roots plus the development CA
deploy/quickstart/quickstart.sh compose up -d --force-recreate surya-gw surya-agentgw
```

## Troubleshoot

- Logs: `deploy/quickstart/quickstart.sh compose logs surya-agentgw` (any service name).
- "the gateways did not come up": run the logs command above; a gateway that refuses
  development material without `-development` names the file or key it refused.
- Start again from nothing: `make quickstart-down && make quickstart`.

## Remove

```sh
make quickstart-down
```

Stops every container, deletes the volumes, removes the generated directory
`deploy/compose/.quickstart` (keys, certificates, passwords) and, if you trusted it, the
development CA.

## How it is tested

`make test-quickstart` (CI, every pull request) brings the stack up within a 10-minute budget,
runs the walkthrough, stops Dex and then the mock model to prove the gateways fail closed,
checks that the gateway images refuse the quick-start material without `-development`, and
tears everything down. `make check-deploy` proves that Dex, `surya-demo` and `-development`
appear in neither the Helm chart, `compose.yaml` nor the air-gap image list, and that every
quick-start port binds to loopback.
