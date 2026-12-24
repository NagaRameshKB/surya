import { useState } from "react";

import { api, type AgentReview, type LiveReview, type Promotion, type ReviewPage } from "../api.ts";
import { Badge, ErrorBox, Subject, useLoad, when } from "../components.tsx";

const why: Record<string, string> = {
  first: "Nobody has reviewed this agent in this environment.",
  expired: "The last review is more than a year old.",
  changed: "It changed since the last review.",
};

// SecurityReview shows what a promotion changes for each agent and takes the reviewer's decision.
// The server refuses the requester, the agents' operators and the release approvers.
export function SecurityReview({ promotion, done }: { promotion: Promotion; done: () => void }) {
  const path = "/v1/releases/promotions/" + promotion.id;
  const page = useLoad(() => api<ReviewPage>(path + "/review"), [promotion.id]);
  const [reason, setReason] = useState("");
  const [err, setErr] = useState<unknown>(undefined);
  const send = async (what: string, body?: unknown) => {
    try {
      await api(path + what, { method: "POST", body });
      setErr(undefined);
      done();
    } catch (e) {
      setErr(e);
    }
  };
  const waiting = promotion.review_agents.length > 0 && !promotion.reviewed_by;
  const ev = page.data?.evaluation;
  return (
    <div data-testid="security-review">
      <ErrorBox error={page.error ?? err} />
      {(page.data?.agents ?? []).map((a) => (
        <Agent key={a.agent} a={a} />
      ))}
      {page.data ? (
        <p>
          Evaluation:{" "}
          {ev ? (
            <>
              <Badge tone={ev.passed ? "ok" : "bad"}>{ev.passed ? "passed" : "failed"}</Badge> {ev.cases_passed} of {ev.cases_total} cases, {ev.redteam_caught} of {ev.redteam_total} attacks caught,{" "}
              {when(ev.finished_at)}
            </>
          ) : (
            "this environment asks for none"
          )}
        </p>
      ) : null}
      <span className="halt-form">
        {waiting ? (
          <button className="primary" disabled={!page.data} onClick={() => send("/review")}>
            Approve the security review
          </button>
        ) : null}
        <input aria-label="Reason for the rejection" placeholder="reason" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} />
        <button className="danger" disabled={!reason.trim()} onClick={() => send("/reject", { reason })}>
          Reject
        </button>
      </span>
    </div>
  );
}

// RenewReview is the yearly review of an agent as it runs now, without a release.
export function RenewReview({ agent, done }: { agent: string; done: () => void }) {
  const path = "/v1/agents/" + encodeURIComponent(agent) + "/review";
  const page = useLoad(() => api<LiveReview>(path), [agent]);
  const [err, setErr] = useState<unknown>(undefined);
  const renew = async () => {
    try {
      await api(path, { method: "POST", body: { digest: page.data!.digest } });
      done();
    } catch (e) {
      setErr(e);
    }
  };
  return (
    <div data-testid={"renew-" + agent}>
      <ErrorBox error={page.error ?? err} />
      {page.data ? (
        <>
          <Agent a={page.data} />
          <button className="primary" onClick={renew}>
            Renew the security review
          </button>
        </>
      ) : null}
    </div>
  );
}

function Agent({ a }: { a: AgentReview }) {
  const r = a.record;
  const external = r.runtime === "external";
  return (
    <div data-testid={"review-" + a.agent}>
      <h3>
        {a.agent} {a.needed ? <Badge tone="warn">needs a review</Badge> : <Badge tone="ok">no review needed</Badge>}
      </h3>
      <p>
        {a.why ? (why[a.why] ?? a.why) : null}{" "}
        {a.last_review ? (
          <small>
            Last reviewed by <Subject sub={a.last_review.reviewer} />, {when(a.last_review.reviewed_at)}.
          </small>
        ) : null}
      </p>
      <p>
        {r.purpose} <small>Owner: {r.owner ? `${r.owner.team} (${r.owner.contact}), operated by ${r.owner.operators.join(", ")}` : "none"}.</small>
      </p>
      {a.changes.length > 0 ? (
        <table className="grid">
          <thead>
            <tr>
              <th>Change</th>
              <th>Now</th>
              <th>After</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {a.changes.map((c) => (
              <tr key={c.what}>
                <td>{c.what}</td>
                <td className="wrap">{c.before ?? "none"}</td>
                <td className="wrap">{c.after ?? "none"}</td>
                <td>{c.needs_review ? <Badge tone="warn">review</Badge> : null}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
      <table className="grid">
        <thead>
          <tr>
            <th>Tool</th>
            <th>Risk</th>
            <th>Reaches</th>
          </tr>
        </thead>
        <tbody>
          {a.tools.map((t) => (
            <tr key={t.name}>
              <td title={t.description}>
                {t.name} {t.shared ? <small>of another team</small> : null}
              </td>
              <td>
                <Badge tone={t.access_mode === "read" ? "" : "warn"}>{t.access_mode}</Badge> {t.destructive ? <Badge tone="bad">destructive</Badge> : null}{" "}
                {t.requires_hitl ? <Badge tone="ok">asks a person</Badge> : null}
              </td>
              <td>{t.hosts.join(", ")}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {external ? (
        <p>
          Version <code>{r.artifact?.version}</code>, code review{" "}
          <a href={r.artifact?.review_url} rel="noreferrer noopener" target="_blank">
            {r.artifact?.review_url}
          </a>
          . Not controlled by SURYA: its code, where it runs, and the tools it runs itself ({(r.local_tools ?? []).join(", ") || "none declared"}).
        </p>
      ) : null}
      {a.prompt ? (
        <details>
          <summary>System prompt</summary>
          <pre>{a.prompt}</pre>
        </details>
      ) : null}
      <details>
        <summary>Whole record</summary>
        <pre>{JSON.stringify(r, null, 2)}</pre>
      </details>
    </div>
  );
}
