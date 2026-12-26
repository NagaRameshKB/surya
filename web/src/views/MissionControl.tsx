import { useState } from "react";
import { api, pct, usd, type Metrics, type Run } from "../api.ts";
import { Badge, ErrorBox, KindBadge, Section, StateBadge, Subject, Tile, short, useLoad, when } from "../components.tsx";
import { navigate } from "../router.ts";

export function MissionControl() {
  const metrics = useLoad(() => api<Metrics>("/v1/metrics/summary"), [], 5000);
  const [filter, setFilter] = useState("");
  const runs = useLoad(() => api<{ runs: Run[] }>("/v1/runs" + (filter ? "?state=" + filter : "")), [filter], 3000);
  const m = metrics.data;
  const budgetTone = m?.budget_limit_micro_usd ? (m.budget_spent_micro_usd / m.budget_limit_micro_usd > 0.9 ? "bad" : "ok") : undefined;
  return (
    <>
      <KillSwitch />
      <Section title="Last 24 hours">
        <ErrorBox error={metrics.error} />
        <div className="tiles">
          <Tile label="Success rate" value={pct(m?.success_rate)} tone={m?.success_rate !== null && m?.success_rate !== undefined && m.success_rate < 0.8 ? "warn" : "ok"} />
          <Tile label="Active runs" value={String(m?.active_runs ?? "—")} />
          <Tile label="LLM cost" value={usd(m?.cost_micro_usd)} hint={`${m?.llm_calls ?? 0} calls`} />
          <Tile label="Cache hit rate" value={pct(m?.cache_hit_rate)} hint={`${m?.cache_hits ?? 0} hits`} />
          <Tile label="Budget" value={usd(m?.budget_spent_micro_usd)} hint={"of " + usd(m?.budget_limit_micro_usd)} tone={budgetTone} />
          <Tile label="Pending approvals" value={String(m?.pending_approvals ?? "—")} tone={m && m.pending_approvals > 0 ? "warn" : undefined} />
          <Tile label="Avg sentinel" value={m ? m.avg_sentinel_score.toFixed(2) : "—"} tone={m && m.avg_sentinel_score >= 0.5 ? "bad" : undefined} />
          <Tile label="Halts" value={String(m?.halt_events ?? "—")} tone={m && m.halt_events > 0 ? "warn" : undefined} />
        </div>
      </Section>
      <Section
        title="Runs"
        actions={
          <select aria-label="Filter by state" value={filter} onChange={(e) => setFilter(e.target.value)}>
            <option value="">all states</option>
            {["WORKING", "COMPLETED", "FAILED", "REJECTED", "CANCELED", "HALTED"].map((s) => (
              <option key={s} value={"TASK_STATE_" + s}>
                {s.toLowerCase()}
              </option>
            ))}
          </select>
        }
      >
        <ErrorBox error={runs.error} />
        <table className="grid" data-testid="runs">
          <thead>
            <tr>
              <th>Run</th>
              <th>Agent</th>
              <th>State</th>
              <th>Step</th>
              <th>Sentinel</th>
              <th>Requested by</th>
              <th>Updated</th>
            </tr>
          </thead>
          <tbody>
            {(runs.data?.runs ?? []).map((r) => (
              <tr key={r.id} className="clickable" onClick={() => navigate("/console/runs/" + encodeURIComponent(r.id))}>
                <td>
                  <a href={"/console/runs/" + encodeURIComponent(r.id)} onClick={(e) => e.preventDefault()}>
                    {short(r.id, 28)}
                  </a>
                </td>
                <td>
                  {r.agent} <KindBadge kind={r.kind} />
                </td>
                <td>
                  <StateBadge state={r.state} />
                </td>
                <td>{r.step || "—"}</td>
                <td>{r.sentinel_score >= 0.5 ? <Badge tone="bad">{r.sentinel_score.toFixed(2)}</Badge> : r.sentinel_score.toFixed(2)}</td>
                <td><Subject sub={r.requested_by} /></td>
                <td>{when(r.updated_at)}</td>
              </tr>
            ))}
            {runs.data && runs.data.runs.length === 0 ? (
              <tr>
                <td colSpan={7} className="empty">
                  No runs in this environment.
                </td>
              </tr>
            ) : null}
          </tbody>
        </table>
      </Section>
    </>
  );
}

// KillSwitch shows the platform halt state and lets an authorized operator engage it. The
// server decides who may (run.halt / killswitch.halt_global need roles and MFA).
function KillSwitch() {
  const status = useLoad(() => api<{ global: string; why?: string }>("/v1/halts/status"), [], 2000);
  const [reason, setReason] = useState("");
  const [err, setErr] = useState<unknown>(undefined);
  const halted = status.data?.global === "halted";
  const haltAll = async () => {
    setErr(undefined);
    try {
      await api("/v1/halts/global", { method: "POST", body: { reason } });
      setReason("");
      status.reload();
    } catch (e) {
      setErr(e);
    }
  };
  return (
    <div className={"killswitch " + (halted ? "halted" : "")} data-testid="killswitch">
      <strong>{halted ? "GLOBAL HALT ENGAGED" : "Platform running"}</strong>
      {halted && status.data?.why ? <span className="why">{status.data.why}</span> : null}
      {!halted ? (
        <span className="halt-form">
          <input aria-label="Global halt reason" placeholder="reason (required)" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1024} />
          <button className="danger" disabled={!reason.trim()} onClick={haltAll}>
            Halt everything
          </button>
        </span>
      ) : (
        <span className="hint">Lifting needs two operators (request + confirm) through the API.</span>
      )}
      <ErrorBox error={err ?? status.error} />
    </div>
  );
}
