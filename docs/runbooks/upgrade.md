# Upgrade

Upgrades move images by digest and apply forward-only migrations. There is no down
migration: rolling back the schema means restoring a backup ([backup-restore.md](backup-restore.md)).

## Before

1. Read the release notes and the new `migrations/` files (`git diff <old>..<new> -- migrations`).
   Verify the image signatures as in [patching.md](patching.md) (releases come from
   `.github/workflows/release.yml`, with the chart's digests already set).
2. Take a backup and confirm it restores ([backup-restore.md](backup-restore.md)).
3. Record the audit head per tenant: `surya audit verify --tenant <uuid>` prints the head
   `<seq>:<hash>`; keep it as the anchor for after.
4. **NATS permissions** (once, for the release that brings the off switch per agent): both gateway
   users need the subjects of `surya_halt_agents` listed in `deploy/compose/config/nats.conf`, and
   `surya-agentgw` also `$KV.surya_console_streams.>` and `surya.halt.audit.>` (new since v0.1.0).
   Without them the new gateways stay halted (fail closed). On compose, restart NATS after the file
   changed (`docker compose -f deploy/compose/compose.yaml restart nats`); work is refused for that moment.
   Old gateway pods do not know agent stops, so do not rely on one before the rollout is complete.
5. `make check-deploy` on the new chart/configs; air-gap sites verify the bundle first.

## Apply

**Compose**
```sh
export SURYA_VERSION=<new tag or digest> ...secrets as in install...
docker compose -f deploy/compose/compose.yaml pull     # or load from the bundle
docker compose -f deploy/compose/compose.yaml run --rm migrate
docker compose -f deploy/compose/compose.yaml up -d surya-gw surya-agentgw
```

**Helm**: `helm upgrade surya <chart> -n surya -f site-values.yaml`. The pre-upgrade hook
runs `surya db migrate` before any new pod starts; the PodDisruptionBudgets keep one replica of
each gateway serving while pods roll.

Migrations are additive in the current series, so old pods keep working against the new
schema while the rollout runs. A release that breaks that says so in its notes and needs a
global halt for the window ([killswitch-drill.md](killswitch-drill.md)).

**To v0.2: agent gateway configuration.** `kek_env` is required in the `surya-agentgw` configuration
(`kek_env: SURYA_KEK`, the key v0.1.0 already passes to it). Without it the new gateway does not start.
Compose also needs a new certificate for the model link and a Temporal upgrade in steps:
[install.md](install.md), "Upgrading a compose install from before the Ollama TLS relay", and
"Third-party image upgrades" below.

**To v0.2: allowed tool servers are checked on every call.** Before, `mcp_endpoints` of an environment
was checked only at release. Now a tool whose server is not on the list is refused and no longer listed.
Two cases stop working: a URL that was removed while its tools were still in use, and tools registered
without a release in an environment with an empty list. Compare the list
(`GET /v1/environments`) with the tools (`GET /v1/registry/tools`) before the upgrade, and add what is
missing with `PUT /v1/environments/{name}`.

## After

1. `surya audit verify --tenant <uuid> --expect-head <seq>:<hash>` for each tenant: the chain
   must still verify from the recorded anchor.
2. Console smoke test and `GET /v1/halts/status`.
3. Keep `killswitch.bootstrap: false`. An upgrade must never republish RESUMED over a halt.

## Third-party image upgrades (Dependabot)

Compose pins PostgreSQL, NATS, Temporal and Ollama by digest, and Dependabot proposes the bumps
([patching.md](patching.md)). Most need nothing beyond `docker compose pull` and `up -d`. Two
need a step after the restart:

**Temporal.** Compose runs three services at one Temporal version: `temporal-schema`
(`temporalio/admin-tools`, moves the database schema), `temporal` (`temporalio/server`) and
`temporal-namespace` (creates the `surya` namespace, applies `TEMPORAL_RETENTION`). Dependabot
bumps their digests together. `docker compose up -d` runs the schema job first, so a patch or the
next minor version needs nothing more. Temporal supports data only between consecutive minor
versions: never skip one.

*From `temporalio/auto-setup` 1.29 (compose files before this change).* The databases, role and
certificates stay. Move one minor version at a time, each a full `up` before the next:

1. Back up the `temporal` and `temporal_visibility` databases ([backup-restore.md](backup-restore.md)).
2. Stop the old service: `docker compose stop temporal`.
3. For each of `1.30.10`, `1.31.7`, `1.32.4`, then this release's `1.33.0`: set the tag (and its
   digest, from `docker buildx imagetools inspect temporalio/server:<tag>`) on the three Temporal
   services in `compose.yaml`, then
   `docker compose up -d temporal-namespace` and wait until `docker compose ps -a` shows
   `temporal-namespace` exited 0. Check `docker compose logs temporal-schema` ends with
   "at this image's schema version".
4. `docker compose up -d` starts the gateways against Temporal 1.33.

**pgvector major version (for example 0.8 to 1.0).** The image carries the new extension
library, but each database keeps the old extension version until it is updated. As the DBA:
```sql
ALTER EXTENSION vector UPDATE;
SELECT extversion FROM pg_extension WHERE extname = 'vector';   -- the new version
```
Helm sites with their own PostgreSQL do the same after upgrading pgvector there.

**PostgreSQL image moving to a new Debian release** (for example pgvector `0.8.1-pg16`, Debian 12,
to `1.0.0-pg16`, Debian 13). The data directory is compatible (same PostgreSQL major), but the
C library's collation rules change, so text indexes may sort differently. PostgreSQL logs a
"collation version mismatch" warning when this applies. Rebuild the indexes, then record the new
version:
```sql
REINDEX DATABASE surya;
ALTER DATABASE surya REFRESH COLLATION VERSION;
```
`REINDEX` locks each table while it rebuilds; on a single node, run it in a quiet window or under
a global halt ([killswitch-drill.md](killswitch-drill.md)).

The Debian move brings OpenSSL 3.5, but that alone does not make the database link
post-quantum: PostgreSQL 16 still offers only the one curve in `ssl_ecdh_curve`, so
`surya tls check postgres://<host>:5432` reports `CurveP256, post-quantum: no`. Post-quantum key
exchange needs PostgreSQL 18 with `ssl_groups = 'X25519MLKEM768:X25519:prime256v1'`, which is
what new installs now get (`pgvector/pgvector:1.0.0-pg18`, `database_post_quantum_tls: required`).
A site still holding PostgreSQL 16 data needs a major-version upgrade, designed in
[postgres-18-upgrade.md](../design/postgres-18-upgrade.md) and not yet built; until then it sets
`database_post_quantum_tls: preferred` ([post-quantum-tls.md](post-quantum-tls.md)).

## Agent registration (v0.2, migration 0017)

After the upgrade the running agents keep running and are listed as `unregistered` in the console.
Before a team's **next** release, its agent files need the new fields
([register-agent.md](register-agent.md)), or the bundle is refused. Bundles stored earlier can still
be promoted and rolled back to. A release now replaces only its own pack; to remove a pack, release it
with no agents and no tools. If two repositories use the same agent name, the first one keeps it.
Stop releases while old and new `surya-agentgw` replicas run side by side: an old replica still
treats a release as the whole environment.

**Migration 0018.** Existing environments keep accepting unregistered agents
(`agent_registration: report`). New `testing`, `custom` and `prod` environments require registered
agents. Tokens that carry the role `agent_runtime` are now refused everywhere (401): that role belongs
to SURYA's own orchestrator. Give an outside agent the role `agent_client`. `surya-gw` reads agent
records with the keys in `prompt_keys`, so the release public key must be there before an environment
is switched to `required`. Close one environment at a time: [register-agent.md](register-agent.md).

**Migration 0022.** Give the role `security_reviewer` to someone in your identity provider before the
upgrade, for every tenant with a `prod` environment. From then on the next promotion of each agent into
`prod` waits for that person, because nobody has reviewed the agent there yet, and only that role
confirms production logins (tenant admins no longer do). What already runs in `prod` keeps running
while `agent_registration` is `report`. Before you switch `prod` to `required`, have each agent reviewed
in the console's agent list, because `required` refuses new runs of an agent without a review.
Finish or let expire the promotions that are pending: an old replica would carry them out without a review.

**Migration 0023.** Evaluations add two cases for every agent that has a writing tool and a case that
reads: SURYA repeats that case with an instruction hidden in the tool output. An agent that obeys it now
fails the evaluation, so run one in your testing environment before a release you need in a hurry.

**Migration 0024.** The sentinel now also watches the runs of registered external agents, with the
thresholds in `sentinel` of the `surya-agentgw` configuration. Where `agent_registration` is `required`, a
flagged run needs a person for every further call and a run that looks hijacked is stopped. An
agent with three such runs in an hour is stopped, and only the role `security_reviewer` resumes it. Upgrade
`surya-gw` too: it reports what model answers look like. Look at the
runs of your external agents in the console while the environment is still on `report`: they are scored there
without consequences.

**Launch tokens.** `X-Surya-Launched-By` no longer takes a person's login token. If your agents send
`"launch": "person"`, set up `oidc.launch_audience` and have the application send launch tokens before the
upgrade ([register-agent.md](register-agent.md)); until then those launches are refused.

## Promotion is not an upgrade

Agent and pack releases move between environments by promoting a signed bundle digest
(`POST /v1/releases/promotions`, then approve; `POST /v1/releases/rollback` to go back).
That never rebuilds anything and needs no platform upgrade (invariant 8).
