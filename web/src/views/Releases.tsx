import { Fragment, useState } from "react";
import { api, type Environment, type Promotion, type Release } from "../api.ts";
import { Badge, ErrorBox, Section, Subject, short, useLoad, when } from "../components.tsx";
import { displayClaims, getClaims, uiConfig } from "../auth.ts";
import { currentDigests } from "../releases.ts";
import { SecurityReview } from "./SecurityReview.tsx";

type Binding = { id: string; repository: string; branch: string; workflow: string; pack_path: string; deploy_environment: string };

const tone: Record<string, string> = { executed: "ok", pending: "warn", rejected: "bad" };
const DIGEST = /^sha256:[0-9a-f]{64}$/;

// Releases is the GitHub & Environment Release Manager: repository bindings, the promotion
// path between environments, this environment's release history (rollback) and promotions
// (request, approve, security review, reject). The server enforces eval gates, quorum, MFA and segregation of duties.
export function Releases() {
  const envs = useLoad(() => api<{ environments: Environment[] }>("/v1/environments"), []);
  const cfg = useLoad(uiConfig, []);
  const me = displayClaims(getClaims()).surya_env;
  const here = envs.data?.environments.find((e) => e.id === me);
  return (
    <>
      <Section title="Promotion path">
        <ErrorBox error={envs.error} />
        <div className="path" data-testid="promotion-path">
          {(envs.data?.environments ?? [])
            .slice()
            .sort((a, b) => order(a, envs.data!.environments) - order(b, envs.data!.environments))
            .map((e) => (
              <span key={e.id} className={"env " + (e.id === me ? "here" : "")}>
                <strong>{e.name}</strong> <small>{e.environment_kind}</small>
                {e.eval_required ? <Badge tone="info">eval gate</Badge> : null}
                {e.approvals_required > 0 ? <Badge tone="warn">{e.approvals_required} approvals</Badge> : null}
              </span>
            ))}
        </div>
      </Section>
      {cfg.data?.releases === true ? <Manager here={here} /> : null}
      {cfg.data?.releases === false ? (
        <Section title="Releases">
          <p className="hint" data-testid="releases-off">
            Release management is not set up on this gateway. To deploy signed packs from GitHub, promote them and roll back, add a <code>release</code> section to the gateway
            configuration.
          </p>
        </Section>
      ) : null}
      <ErrorBox error={cfg.error} />
    </>
  );
}

// Manager holds what needs the release pipeline; the gateway serves its API only when configured.
function Manager({ here }: { here?: Environment }) {
  const hist = useLoad(() => api<{ releases: Release[] }>("/v1/releases"), [], 5000);
  const proms = useLoad(() => api<{ promotions: Promotion[] }>("/v1/releases/promotions"), [], 5000);
  const binds = useLoad(() => api<{ bindings: Binding[] }>("/v1/github/bindings"), []);
  const [digest, setDigest] = useState("");
  const [err, setErr] = useState<unknown>(undefined);
  const [note, setNote] = useState("");
  const [open, setOpen] = useState("");
  const act = async (what: string, path: string, body?: unknown) => {
    setErr(undefined);
    setNote("");
    try {
      const out = await api<{ status?: string; action?: string }>(path, { method: "POST", body });
      setNote(`${what}: ${out?.status ?? out?.action ?? "done"}`);
      hist.reload();
      proms.reload();
    } catch (e) {
      setErr(e);
    }
  };
  const current = currentDigests(hist.data?.releases ?? []);
  return (
    <>
      <Section title="GitHub bindings">
        <ErrorBox error={binds.error} />
        <table className="grid">
          <tbody>
            {(binds.data?.bindings ?? []).map((b) => (
              <tr key={b.id}>
                <td>
                  <code>{b.repository}</code>@{b.branch}
                </td>
                <td>{b.workflow}</td>
                <td>{b.pack_path}</td>
                <td>deploys to {b.deploy_environment}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Section>
      <Section title={`Releases in ${here?.name ?? "this environment"}`}>
        <ErrorBox error={hist.error} />
        <table className="grid" data-testid="releases">
          <thead>
            <tr>
              <th>Pack</th>
              <th>Digest</th>
              <th>Commit</th>
              <th>Action</th>
              <th>Released</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {(hist.data?.releases ?? []).map((r) => (
              <tr key={r.id}>
                <td>{r.pack}</td>
                <td>
                  <code title={r.digest}>{short(r.digest, 19)}</code>
                </td>
                <td>
                  <code>{short(r.commit_sha, 10)}</code>
                </td>
                <td>{r.action}</td>
                <td>{when(r.released_at)}</td>
                <td>{!current.has(r.digest) ? <button onClick={() => act("rollback", "/v1/releases/rollback", { digest: r.digest })}>Roll back to this</button> : <Badge tone="ok">current</Badge>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Section>
      <Section title="Promotions">
        <ErrorBox error={proms.error ?? err} />
        {note ? <p className="note">{note}</p> : null}
        {here?.promote_from ? (
          <div className="promote">
            <input aria-label="Digest to promote" placeholder={`sha256:… current release of ${here.promote_from}`} value={digest} onChange={(e) => setDigest(e.target.value.trim())} />
            <button className="primary" disabled={!DIGEST.test(digest)} onClick={() => act("promotion", "/v1/releases/promotions", { digest })}>
              Promote from {here.promote_from}
            </button>
          </div>
        ) : (
          <p className="hint">This environment has no promotion source; it receives releases from GitHub.</p>
        )}
        <table className="grid" data-testid="promotions">
          <tbody>
            {(proms.data?.promotions ?? []).map((p) => (
              <Fragment key={p.id}>
                <tr>
                  <td>
                    <code title={p.digest}>{short(p.digest, 19)}</code>
                  </td>
                  <td>
                    <Subject sub={p.requested_by} />
                  </td>
                  <td>
                    <Badge tone={tone[p.status] ?? ""}>{p.status}</Badge>
                    {p.rejected_by ? (
                      <small>
                        by <Subject sub={p.rejected_by} />: {p.reason}
                      </small>
                    ) : null}
                  </td>
                  <td>
                    {p.approvals}/{p.approvals_required}
                  </td>
                  <td>
                    {p.reviewed_by ? (
                      <Badge tone="ok">security review done</Badge>
                    ) : p.review_agents.length > 0 ? (
                      <Badge tone="warn" title={p.review_agents.join(", ")}>
                        security review
                      </Badge>
                    ) : null}
                  </td>
                  <td>
                    {p.status === "pending" ? (
                      <>
                        <button onClick={() => act("approval", `/v1/releases/promotions/${p.id}/approve`)}>Approve</button>{" "}
                        <button onClick={() => setOpen(open === p.id ? "" : p.id)}>{open === p.id ? "Hide" : "Look at it"}</button>
                      </>
                    ) : null}
                  </td>
                </tr>
                {open === p.id && p.status === "pending" ? (
                  <tr>
                    <td colSpan={6}>
                      <SecurityReview
                        promotion={p}
                        done={() => {
                          hist.reload();
                          proms.reload();
                        }}
                      />
                    </td>
                  </tr>
                ) : null}
              </Fragment>
            ))}
          </tbody>
        </table>
      </Section>
    </>
  );
}

// order ranks environments along promote_from edges (sources first).
function order(e: Environment, all: Environment[]): number {
  let n = 0;
  for (let cur: Environment | undefined = e; cur?.promote_from && n < all.length; n++) {
    cur = all.find((x) => x.name === cur!.promote_from);
  }
  return n;
}
