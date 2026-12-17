# Design: ten-minute quick start (OSS-01)

Issue: [#38](https://github.com/NagaRameshKB/surya/issues/38). Requirement:
[OSS-01](../requirements/oss-adoption.md#oss-01-ten-minute-quick-start). Plan:
[v0.2-plan.md](../requirements/v0.2-plan.md) (track C, critical path).
Status: **approved** 2026-12-17 (PR #62). The code follows in its own PR, after the OSS-08
Compose TLS change (#45, PR #74); section 16 records where it differs from this text.

## 1. Problem

Today the first governed call needs an external OIDC provider, a PKI, seven generated secrets,
signed keys in two config files, a GitHub binding to load a pack and four services
(`docs/runbooks/install.md`). There is also no MCP server or model to call without a model
download. Most evaluators stop before they see SURYA do anything.

## 2. Goals and non-goals

Goals (the acceptance criteria of #38):
1. One command on a machine with only Docker (and a POSIX shell: Linux, macOS, WSL2) brings up
   a single-node demo with a bundled development IdP, generated development keys and
   certificates, a mock model, a demo MCP server, `core-ops-demo` loaded and the console open.
   The console shows a run within 10 minutes, image pulls included.
2. A scripted walkthrough (about 2 minutes on screen): a blocked write, a human approval, a
   quarantined tool output and a kill-switch halt.
3. Development keys and certificates are marked, and both gateways refuse them unless a
   development flag is set. The production install path is unchanged.
4. The quick start runs in CI on every pull request.

Non-goals: a production profile, a Helm quick start (kind/k3d), Windows without WSL2, real
model quality (a real provider key can be added later, section 8), HA or persistence guarantees.

## 3. Safety properties (the contract)

- **P1. Production is unchanged.** Dex, the demo services and the development flag never appear
  in `compose.yaml`, the Helm chart or the air-gap bundle. Tests assert all three (section 11).
- **P2. Development material is refused by default.** Without `-development`, each gateway
  refuses to start if it loads any development-marked key, secret or certificate (section 5).
- **P3. Development signatures never verify in production.** A development key signs a
  different message (domain separation), so relabelling a development public key as a
  production one does not make anything the quick start signed verify.
- **P4. The flag relaxes nothing else.** OPA, RLS, audit-before-action, HITL, the sentinel,
  quarantine, TLS 1.3 and fail-closed behaviour run exactly as in production. The walkthrough
  proves this because it shows those controls acting.
- **P5. Visible.** A gateway in development mode says so: a startup warning, the metric
  `surya_development_mode 1`, `/healthz` reports it and a banner on every console page.
- **P6. Local only.** Every published port binds to `127.0.0.1`, so a stack running with
  development keys is never reachable from the network.

## 4. What the user runs

```sh
git clone https://github.com/NagaRameshKB/surya && cd surya
make quickstart        # or: deploy/quickstart/quickstart.sh (make is a thin wrapper)
make quickstart-demo   # the scripted walkthrough, while the console is open
make quickstart-down   # stops the stack, deletes its volumes and generated material
```

`quickstart.sh` (POSIX sh, no host tools besides Docker):
1. Runs `surya dev init` in the `surya` image. It writes the generated material into
   `deploy/compose/.quickstart/` (git-ignored, mode 0700/0600; section 5). Nothing is ever
   written to an `.env` file, so the secrets hook and `sec-secrets` rules still hold.
2. Exports the generated secrets into the environment of the `docker compose` process only and
   runs `docker compose -f compose.yaml -f compose.quickstart.yaml up -d` with an explicit
   service list (Ollama is not started).
3. Runs `surya dev seed` (section 9), waits for both gateways' `/healthz`, prints the console
   URL, the three demo users and their passwords, and how to accept the development
   certificate (section 7).

Images: the published, cosign-signed images once OSS-02 ships (`SURYA_VERSION=v0.2.x`);
until then and in CI, local builds (`SURYA_VERSION=dev`).

## 5. Development material and the `-development` flag

`surya dev init` generates, fresh on each machine (nothing development-only is committed):

| Material | Marking | Refused without the flag by |
|---|---|---|
| halt, release (tool/prompt/bundle) signing keys | algorithm prefix `dev-` (`dev-ed25519+mldsa65:…`) | `signing.ParseKeyring` / `ParsePrivateKey` unless the caller passes `AllowDevelopment` |
| `SURYA_KEK`, `SURYA_CACHE_KEY`, `SURYA_HALT_SEED` | value prefix `dev:` | the gateways' secret loaders |
| CA and every certificate (gateways, Dex, NATS, PostgreSQL, Temporal, demo services) | subject `O=SURYA development (quick start)`; the CA is name-constrained to `localhost`, `.localhost` and the compose service names | a startup scan of every certificate a gateway loads: serving pair, client pairs, every `ca_file`, the CA bundle |
| `oidc.claims_from_groups` (section 7) | a config key | config validation |
| database and Temporal passwords | none possible | (never leave the machine; deleted by `quickstart-down`) |

Domain separation (P3): a `dev-` key signs `surya.<kind>.v1+dev+<alg>\n<sha256>` instead of
`surya.<kind>.v1+<alg>\n<sha256>`, and a keyring entry's marking decides which message it
checks. A production keyring entry therefore never accepts a development signature.

The flag is a command-line flag (`-development`) on `surya-gw` and `surya-agentgw`, not a config
key, so a copied config file never carries it. Only `compose.quickstart.yaml` sets it. The
`surya dev` subcommands only produce development material and do nothing else.

## 6. Layout

| Path | What |
|---|---|
| `deploy/compose/compose.quickstart.yaml` | overlay: adds Dex and the demo services, sets `-development`, mounts the generated configs, binds ports to 127.0.0.1. Its own file, not a profile in `compose.yaml`, so P1 holds and `deploy/airgap/third-party-images.sh` (which reads only `compose.yaml`) keeps Dex out of the bundle |
| `deploy/quickstart/` | `quickstart.sh`, Dex config template, gateway config templates, mock model scenarios |
| `cmd/surya-demo` | one quick-start-only binary with two modes: `llm` (OpenAI-compatible mock) and `mcp` (the `demo-ops` MCP server). Built from the same Dockerfile; never in Helm or the air-gap bundle |
| `cmd/surya` `dev init`, `dev seed`, `dev walkthrough` | generation, pack seeding, the scripted demo |
| `test/quickstart/` (build tag `quickstart`) | the CI suite (section 11) |

## 7. Identity: Dex

Settled: Dex, quick start only, pinned by digest (`ghcr.io/dexidp/dex`, v2.46.x at the time of
writing), listed in `supply-chain/stack-manifest.json` (Apache-2.0), scanned daily, bumped by
Dependabot, never in Helm, production Compose or the air-gap bundle.

- **Users:** three static users (`operator`, `approver`, `admin`), random passwords from
  `dev init`, bcrypt-hashed into the generated Dex config. Dex signs with RS256, already in
  SURYA's default allowlist.
- **Claims (the one gap):** Dex cannot emit custom claims, and SURYA needs `surya_tenant`,
  `surya_env`, `surya_env_kind` and `surya_roles`. Static users can carry `groups` (Dex 2.45+).
  Proposed: `oidc.claims_from_groups: {prefix: "surya:"}`, accepted only with `-development`,
  maps groups `surya:tenant:<uuid>`, `surya:env:<uuid>`, `surya:env-kind:<kind>` and
  `surya:role:<role>` to the same principal fields. Exactly one tenant, env and env-kind group
  or the token is refused (fail closed). When a token also has the native claims, the token is
  refused, so there is never a choice between two sources.
- **Audience:** Dex sets `aud` to the client id. The console client `surya-console` is a trusted
  peer of clients `surya-agentgw` and `surya-gw`, and the console asks for
  `audience:server:client_id:surya-agentgw`. That needs a small console change: extra scopes
  from `console.scopes` in config (today the scope is fixed to `openid`). CORS for the console
  origin is set with Dex `web.allowedOrigins`.
- **Issuer host:** `https://dex.localhost:5556/dex`. Browsers resolve `*.localhost` to loopback;
  inside the network `dex.localhost` is a network alias of the Dex container. The first code
  step checks that Go's resolver does not short-circuit `.localhost` in the gateways; if it
  does, the fallback is `host-gateway` with `extra_hosts`.
- **Certificates in the browser:** the console (`https://localhost:8444`) and Dex use
  development certificates. Default: the script tells the user to open both URLs once and accept
  the warning. Optional `make quickstart-trust` adds the name-constrained development CA to the
  host trust store (asks for sudo; `quickstart-down` removes it).
- **Scripted logins:** a confidential client `surya-quickstart-cli` with the password grant,
  used only by `surya dev walkthrough` and the CI suite.

## 8. Demo services (`surya-demo`)

- **Mock model** (`llm` mode): `/v1/chat/completions` and `/v1/embeddings`, deterministic. It
  reads a scenario file that maps the triage agent's step to a scripted reply (plan, tool call,
  answer). It sits on the `models` network like Ollama, so it reaches nothing else.
- **Demo MCP server** (`mcp` mode): serves `demo-ops/read_metrics` and
  `demo-ops/restart_service` at `mcp.demo-ops.internal` (network alias, development
  certificate), so `core-ops-demo` loads unchanged. One metrics response carries an embedded
  instruction, to show quarantine.
- **Real provider later:** the gateway config template has a commented `anthropic`/`openai`
  model; the user exports the key and restarts `surya-gw`. Nothing else changes.

## 9. Loading the pack without GitHub

Production loads packs only through the two-channel GitHub gate (`internal/release`). Offline
that gate cannot run, so `surya dev seed` (operator CLI, `SURYA_ADMIN_DSN`) creates the tenant
and environments (`dev`, `prod`), builds the canonical bundle of `domain-packs/core-ops-demo`
with `internal/release/bundle`, signs it with the `dev-` release key and stores and deploys it
through the same `bundle.Validate` and materialize path, with an audit record
`release.bundle_seeded` (system actor `quickstart`). It never weakens the release gate: in a
production install the gateways' keyrings hold no `dev-` key, so P3 makes anything seeded this
way fail verification at load (invariant 4).

## 10. The walkthrough

`surya dev walkthrough` (in the `surya` image) logs in as the demo users and drives runs while
the console is open on Mission Control. Each step waits for its outcome and prints it:
1. **Blocked write:** `operator` runs triage in `prod`; `restart_service` pauses for HITL.
2. **Human approval:** `approver` approves in the console inbox (or `--auto` approves via the
   API); the restart runs and the audit chain shows both.
3. **Quarantined tool output:** a metrics response with an injected instruction reaches the
   dual-LLM extractor; only bounded JSON goes on, and the sentinel flags the run.
4. **Kill-switch halt:** `admin` halts a running run; the next tool call is refused within
   100 ms and the console shows the halt.

`--assert` turns each printed outcome into a check with a non-zero exit, which CI uses.

## 11. CI and tests

New workflow job `quickstart` on every pull request: builds the images, runs `quickstart.sh`,
measures time to the first run (budget 10 minutes; fails above it), runs
`surya dev walkthrough --assert` and the `test/quickstart` suite, then `quickstart-down`.

Tests, each failing without its change (`make check-tests`, `test/components.json`):

| Test | Proves |
|---|---|
| `TestDevKeysRefusedWithoutFlag` (signing, both gateway configs) | P2, every row of the table in section 5 |
| `TestDevSignatureNeverVerifiesUnderProductionKey` | P3 |
| `TestDevCertificateRefusedWithoutFlag` | P2 for serving, client and CA files |
| `TestClaimsFromGroups` (refused without the flag; ambiguous or mixed sources refused) | section 7, fail closed |
| `TestQuickstartAbsentFromProduction` (`check-deploy`: Helm template, `compose.yaml`, air-gap image list) | P1 |
| `TestQuickstartPortsLoopbackOnly` | P6 |
| `TestDevelopmentModeIsVisible` (metric, `/healthz`, console banner in `test/web`) | P5 |
| `TestQuickstartWalkthrough` (the four outcomes) | goals 1, 2, 4 and P4 |
| `TestQuickstartDexOutageFailsClosed` (chaos: Dex stopped, new logins fail, no request served unauthenticated) | Dex chaos entry required by the decision |
| `TestQuickstartMockModelOutageFailsClosed` (chaos) | `surya-demo` dependency entry |

The daily scan also reads `compose.quickstart.yaml` (`make sec-images-third-party`), and
Dependabot's `docker-compose` entry covers it (same directory; the code PR checks that
Dependabot sees it).

## 12. Threats (STRIDE)

| Threat | Mitigation | Test |
|---|---|---|
| Spoofing: quick-start keys or Dex deployed to production by copy-paste | marking + refusal without the flag (P2); flag not in config files; Dex absent from production artifacts (P1) | `TestDevKeysRefusedWithoutFlag`, `TestQuickstartAbsentFromProduction` |
| Tampering: development public key relabelled as production | domain-separated signatures (P3) | `TestDevSignatureNeverVerifiesUnderProductionKey` |
| Elevation: group mapping used in production to forge tenant scope | mapping accepted only with the flag; one source, exactly one value | `TestClaimsFromGroups` |
| Elevation: the trusted development CA abused for other sites | CA name-constrained to localhost and service names; trusting it is opt-in | `TestDevCAIsNameConstrained` |
| Information disclosure: the demo reachable from the LAN | ports bound to 127.0.0.1 (P6) | `TestQuickstartPortsLoopbackOnly` |
| Denial of service: Dex down | gateways fail closed, as with any IdP | `TestQuickstartDexOutageFailsClosed` |
| Repudiation: pack seeded outside the release gate | `release.bundle_seeded` audited before the deploy | `TestQuickstartWalkthrough` (audit chain verified) |

## 13. Delivery

One code PR for #38, after approval and after #45's Compose TLS change merges (its own PR,
ahead of the rest of #45), in this order
of commits: signing marking and refusal; gateway refusal, flag and visibility; group claims and
console scopes; `surya-demo`; `surya dev init/seed/walkthrough`; Compose overlay and script;
CI job, check-deploy tests, components and stack manifest; README quick start and a runbook
page. Plan dates: start in the week of 17 Dec, done by 9 Jan. Risk to 31 Jan: low; the
unknowns are the `.localhost` resolution and the 10-minute budget on a cold GitHub runner,
both checked in the first days of the code PR.

## 14. Decisions (Ram, 2026-12-17)

1. **Group-to-claim mapping only in development mode.** The production authentication surface
   is unchanged; a general feature for IdPs without custom claims can be proposed later, with
   its own review, if users ask.
2. **Certificates in the browser:** click-through warnings by default; installing the
   name-constrained development CA is opt-in only (`make quickstart-trust`, documented).
3. **Our own mock model:** the `surya-demo` binary (no third-party mock image to pin and scan;
   deterministic results in CI).

## 15. Falsification checks (for the code PR's CoVe)

1. Does either gateway start with a `dev-` key and no flag? (`TestDevKeysRefusedWithoutFlag`)
2. Does a signature from a development key verify under the same bytes without `dev-`?
3. Does `helm template` or `third-party-images.sh` output mention Dex or `surya-demo`?
4. Does any quick-start port listen on a non-loopback address? (`ss -ltn` in the CI job)
5. Does a token with two tenant groups, or groups plus native claims, get through?
6. Is the first run visible within 10 minutes on a cold runner? (the CI job's timing line)

## 16. Implementation notes (code PR, 2026-12-17)

Where the code differs from the text above, and why:
- **P5 visibility:** the gateways expose no Prometheus endpoint, so there is no
  `surya_development_mode` metric. Instead every response (including `/healthz`) carries
  `Surya-Development-Mode: 1`, the startup log warns, and the console shows a banner on every
  page (`TestDevelopmentModeIsVisible`, `TestConfigJSONDevelopmentAndScopes`).
- **Environments:** `surya dev seed` creates one `dev` environment, not `dev` and `prod`. Dex
  issues no `acr`, and prod changes need MFA; the blocked write in step 1 comes from the A2A
  agent's `force_hitl_tools`, which pauses `restart_service` in any environment.
- **Seeding:** `release.Service.SeedDevelopment` stores the dev-signed bundle and deploys it
  through the normal deploy path (audit `release.bundle_seeded`, actor `quickstart`); it refuses
  unless the service's release key is a `dev-` key. The bundle adds the extractor prompt
  `surya-quarantine` (`deploy/quickstart/pack-extra`), which the quarantine step needs.
- **Walkthrough:** there is no `--assert` flag; a step without its expected outcome always exits
  non-zero. Step 3 checks that the run completes without planning or proposing
  `restart_service` and prints the sentinel score (the mock's facts score 0, so the sentinel
  does not flag it). Step 4 halts a run that is waiting for approval and checks that approving
  it afterwards does not run it (it ends `TASK_STATE_CANCELED`).
- **Mock model:** `demo-small` is marked `injection_hardened` (it answers from a fixed script
  and never follows its input; tainted content may only reach hardened models) and priced at a
  nominal $0.10 per million tokens, because the budget ledger refuses a zero reservation. The
  seeded `dev` environment has a $10 monthly and $1 per-run budget.
- **NATS:** the development client certificates carry the development organisation, so
  `surya dev init` maps the NATS users to those subjects in the generated `nats.conf`.
- **Registry gate:** `scripts/check-components.sh` now also reads `compose.quickstart.yaml`:
  its third-party services (Dex) need a `quickstart`-suite outage test, and binaries whose image
  it runs (`surya`, `surya-demo`) need `quickstart` tests.
- **Falsification check 4** (loopback ports) is proven statically by
  `TestQuickstartPortsLoopbackOnly` over the overlay, not by `ss -ltn` in the CI job.
