import { useState } from "react";
import { api, type Approval, type Run, type Trace } from "../api.ts";
import { Badge, ErrorBox, Section, Subject, short, useLoad, when } from "../components.tsx";
import { navigate } from "../router.ts";

// Inbox lists pending human approvals; a reviewer sees the exact arguments (anyone else a
// redacted preview), the digest that binds the decision, and the run's plan and latest
// reasoning before deciding.
// Policy enforces the rest server-side: no self-approval, MFA where required, one use.
export function Inbox() {
  const list = useLoad(() => api<{ approvals: Approval[] }>("/v1/approvals"), [], 4000);
  const [sel, setSel] = useState<string | undefined>(undefined);
  const [decided, setDecided] = useState<Approval[]>([]); // this session's decisions stay visible
  const items = list.data?.approvals ?? [];
  const current = [...items, ...decided].find((a) => a.id === sel) ?? items[0];
  return (
    <div className="split">
      <Section title={`Pending approvals (${items.length})`}>
        <ErrorBox error={list.error} />
        <ul className="inbox" data-testid="inbox">
          {items.length === 0 ? <li className="empty">Nothing waiting for a decision.</li> : null}
          {items.map((a) => (
            <li key={a.id} className={current?.id === a.id ? "active" : ""} onClick={() => setSel(a.id)}>
              <strong>{a.tool}</strong>
              <span>by <Subject sub={a.requested_by} /></span>
              <span className="hint">expires {when(a.expires_at)}</span>
            </li>
          ))}
        </ul>
      </Section>
      {current ? (
        <Decision
          key={current.id + current.status}
          a={current}
          onDone={(a) => {
            setDecided((d) => [a, ...d.filter((x) => x.id !== a.id)]);
            setSel(a.id);
            list.reload();
          }}
        />
      ) : (
        <Section title="Decision">{null}</Section>
      )}
    </div>
  );
}

function Decision({ a, onDone }: { a: Approval; onDone: (a: Approval) => void }) {
  const ctx = useLoad(
    () => (a.run_id ? api<{ run: Run; traces: Trace[] }>("/v1/runs/" + encodeURIComponent(a.run_id)) : Promise.resolve(undefined)),
    [a.run_id],
  );
  const [reason, setReason] = useState("");
  const [err, setErr] = useState<unknown>(undefined);
  const result = a.status === "pending" ? "" : a.status;
  const decide = async (approve: boolean) => {
    setErr(undefined);
    try {
      const out = await api<Approval>(`/v1/approvals/${a.id}/decision`, { method: "POST", body: { approve, reason } });
      onDone({ ...a, ...out, args: a.args });
    } catch (e) {
      setErr(e);
    }
  };
  const lastReason = [...(ctx.data?.traces ?? [])].reverse().find((t) => t.kind === "plan" || t.kind === "tool");
  return (
    <Section title="Decision">
      <div data-testid="decision">
        <dl className="facts">
          <dt>Tool</dt>
          <dd>
            <code>{a.tool}</code> on <code>{a.server}</code>
          </dd>
          <dt>Requested by</dt>
          <dd>
            <Subject sub={a.requested_by} />
          </dd>
          {a.agent ? (
            <>
              <dt>Agent</dt>
              <dd data-testid="approval-agent">
                {a.agent}
                {a.launched_by ? (
                  <>
                    , launched by <Subject sub={a.launched_by} />
                  </>
                ) : null}
                <div>
                  <small>Its launcher and its operators cannot decide.</small>
                </div>
              </dd>
            </>
          ) : null}
          <dt>Arguments digest</dt>
          <dd>
            <code title={a.args_sha256}>{short(a.args_sha256, 16)}</code>
          </dd>
          {a.run_id ? (
            <>
              <dt>Run</dt>
              <dd>
                <a href={"/console/runs/" + encodeURIComponent(a.run_id)} onClick={(e) => (e.preventDefault(), navigate("/console/runs/" + encodeURIComponent(a.run_id!)))}>
                  {a.run_id}
                </a>
              </dd>
            </>
          ) : null}
        </dl>
        <h3>Proposed change</h3>
        <table className="grid diff" data-testid="diff">
          <thead>
            <tr>
              <th>Argument</th>
              <th>Value to apply</th>
            </tr>
          </thead>
          <tbody>
            {Object.entries(a.args ?? {}).map(([k, v]) => (
              <tr key={k} className="added">
                <td>
                  <code>{k}</code>
                </td>
                <td>
                  <code>+ {typeof v === "string" ? v : JSON.stringify(v)}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {a.args_redacted ? (
          <p className="hint" data-testid="args-redacted">
            Values are redacted: only a reviewer who may decide here sees the exact arguments.
          </p>
        ) : null}
        <p className="hint">Values are redacted for display; the decision binds to the digest of the exact arguments.</p>
        {ctx.data ? (
          <>
            <h3>Run context</h3>
            <p>
              Plan: {ctx.data.run.plan.map((p) => (ctx.data!.run.proposed.includes(p) ? <Badge key={p} tone="warn">{p}</Badge> : <Badge key={p}>{p}</Badge>))}
            </p>
            {lastReason ? <p className="summary">“{lastReason.reasoning_summary}”</p> : null}
          </>
        ) : null}
        <ErrorBox error={ctx.error} />
        {result ? (
          <p>
            <Badge tone={result === "approved" ? "ok" : "warn"}>{result}</Badge>
          </p>
        ) : (
          <div className="decide">
            <input aria-label="Decision reason" placeholder="reason (change ticket, rationale)" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1024} />
            <button className="primary" onClick={() => decide(true)}>
              Approve
            </button>
            <button className="danger" onClick={() => decide(false)}>
              Reject
            </button>
          </div>
        )}
        <ErrorBox error={err} />
      </div>
    </Section>
  );
}
