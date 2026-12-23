# SURYA production runbooks

Each runbook names the exact commands it relies on; every command exists in this repository
(`surya`, `surya-gw`, `surya-agentgw`, `deploy/airgap/*.sh`, `make` targets). Nothing here
asks you to put a secret in a file: secrets come from the operator's shell or from a
Kubernetes Secret created out of band.

| Runbook | Use it when |
|---|---|
| [install.md](install.md) | first install, single node (compose) or Kubernetes (Helm) |
| [register-agent.md](register-agent.md) | a team adds an agent, built in SURYA or elsewhere, or shares an environment |
| [airgap.md](airgap.md) | building, carrying and installing the offline bundle |
| [upgrade.md](upgrade.md) | moving to a new SURYA version (migrations, images by digest) |
| [patching.md](patching.md) | a security fix: deadlines, the automatic fast lane, signed releases |
| [compatibility.md](compatibility.md) | setting up the nightly provider and MCP suite, or one of its checks fails |
| [key-rotation.md](key-rotation.md) | rotating the halt, release, tool, cache (KEK) and TLS keys |
| [killswitch-drill.md](killswitch-drill.md) | the quarterly halt drill, and a real emergency halt |
| [backup-restore.md](backup-restore.md) | backing up and restoring PostgreSQL, NATS and Temporal |
| [disaster-recovery.md](disaster-recovery.md) | losing a node, a zone or the site |
| [incident-response.md](incident-response.md) | a suspected compromise, injection or data leak |
| [trace-retention.md](trace-retention.md) | purging decision traces and run rows past retention |
| [post-quantum-tls.md](post-quantum-tls.md) | checking TLS peers and moving `post_quantum_tls` to `required` |
| [soak-runner.md](soak-runner.md) | setting up the AWS soak runner and running the OSS-05 soak |

Roles used below: **platform operator** (OIDC role `platform_operator`, MFA), **tenant admin**
(`tenant_admin`), **DBA** (holds `SURYA_ADMIN_DSN`, the database owner/superuser), **auditor**
(`SURYA_AUDIT_DSN`, role `surya_auditor`).
