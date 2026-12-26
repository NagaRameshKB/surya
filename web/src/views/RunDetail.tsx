import { useEffect, useMemo, useState } from "react";
import { api, type Run, type Trace } from "../api.ts";
import { getToken } from "../auth.ts";
import { Badge, ErrorBox, KindBadge, Section, StateBadge, Subject, when } from "../components.tsx";
import { deviations, layoutPlan } from "../dag.ts";
import { stream } from "../sse.ts";
import { PlanGraph } from "./PlanGraph.tsx";

// RunDetail is the live view of one run: plan DAG, deviation alerts, the runtime CoT trace
// inspector and the run kill switch. Updates arrive as server-sent events.
export function RunDetail({ id }: { id: string }) {
  const [run, setRun] = useState<Run | undefined>(undefined);
  const [traces, setTraces] = useState<Trace[]>([]);
  const [live, setLive] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const [selected, setSelected] = useState<number | undefined>(undefined);

  useEffect(() => {
    const ac = new AbortController();
    let last = "";
    setRun(undefined);
    setTraces([]);
    const connect = async () => {
      for (let attempt = 0; !ac.signal.aborted && attempt < 30; attempt++) {
        setLive(true);
        let ended = false;
        try {
          const status = await stream(
            "/v1/runs/" + encodeURIComponent(id) + "/events",
            getToken(),
            (e) => {
              if (e.event === "run" || e.event === "end") setRun(JSON.parse(e.data) as Run);
              if (e.event === "trace") {
                const t = JSON.parse(e.data) as Trace;
                last = e.id;
                setTraces((ts) => (ts.some((x) => x.seq === t.seq) ? ts : [...ts, t]));
              }
              if (e.event === "end") ended = true;
            },
            ac.signal,
            last,
          );
          if (status !== 200) {
            setError(new Error(status === 404 ? "run not found in this environment" : `stream refused (${status})`));
            if (status !== 429) break;
          }
        } catch (e) {
          if (ac.signal.aborted) break;
          setError(e);
        }
        setLive(false);
        if (ended) break;
        await new Promise((r) => setTimeout(r, 1000 * Math.min(attempt + 1, 5)));
      }
    };
    void connect();
    return () => ac.abort();
  }, [id]);

  const layout = useMemo(() => (run ? layoutPlan(run, traces) : undefined), [run, traces]);
  const alerts = useMemo(() => deviations(traces), [traces]);
  const current = traces.find((t) => t.seq === selected) ?? traces[traces.length - 1];

  return (
    <>
      <ErrorBox error={error} />
      {run ? (
        <Section
          title={`Run ${run.id}`}
          actions={
            <>
              {live ? <Badge tone="info">live</Badge> : null}
              <KindBadge kind={run.kind} />
              <StateBadge state={run.state} />
              {!run.finished_at ? <HaltRun id={run.id} client={run.kind === "client"} /> : null}
            </>
          }
        >
          <dl className="facts">
            <dt>Agent</dt>
            <dd>{run.agent}</dd>
            <dt>Requested by</dt>
            <dd data-testid="requested-by">
              <Subject sub={run.requested_by} />
            </dd>
            {run.launched_by ? (
              <>
                <dt>Launched by</dt>
                <dd>
                  <Subject sub={run.launched_by} />
                </dd>
              </>
            ) : null}
            <dt>Current step</dt>
            <dd>{run.step || "—"}</dd>
            <dt>Sentinel score</dt>
            <dd>{run.sentinel_score.toFixed(3)}</dd>
            <dt>Started</dt>
            <dd>{when(run.started_at)}</dd>
            <dt>Finished</dt>
            <dd>{when(run.finished_at)}</dd>
            {run.detail ? (
              <>
                <dt>Detail</dt>
                <dd>{run.detail}</dd>
              </>
            ) : null}
          </dl>
          {layout ? <PlanGraph layout={layout} /> : null}
        </Section>
      ) : null}
      <Section title={`Deviation alerts (${alerts.length})`}>
        <ul className="alerts" data-testid="alerts">
          {alerts.length === 0 ? <li className="empty">No deviations recorded.</li> : null}
          {alerts.map((a) => (
            <li key={a.seq} className={a.level} onClick={() => setSelected(a.seq)}>
              <Badge tone={a.level === "critical" ? "bad" : "warn"}>{a.level}</Badge> #{a.seq} {a.text}
            </li>
          ))}
        </ul>
      </Section>
      <div className="split">
        <Section title={`Decisions (${traces.length})`}>
          <ol className="timeline" data-testid="timeline">
            {traces.map((t) => (
              <li key={t.seq} className={(current?.seq === t.seq ? "active " : "") + t.kind} onClick={() => setSelected(t.seq)}>
                <span className="kind">{t.kind}</span> {t.selected_action || "—"}
                <span className="conf">{t.confidence ? t.confidence.toFixed(2) : ""}</span>
              </li>
            ))}
          </ol>
        </Section>
        <Section title="Trace inspector">{current ? <Inspector t={current} /> : <p className="empty">No decisions yet.</p>}</Section>
      </div>
    </>
  );
}

function Inspector({ t }: { t: Trace }) {
  return (
    <div className="inspector" data-testid="inspector">
      <p className="summary">{t.reasoning_summary || "(no reasoning summary)"}</p>
      <dl className="facts">
        <dt>Selected action</dt>
        <dd>
          <code>{t.selected_action || "—"}</code>
        </dd>
        <dt>Confidence</dt>
        <dd>{t.confidence.toFixed(3)}</dd>
        <dt>Input trust</dt>
        <dd>{t.input_trust.replace("TRUST_LEVEL_", "").toLowerCase()}</dd>
        <dt>Trace / span</dt>
        <dd>
          <code>
            {t.trace_id}/{t.span_id}
          </code>
        </dd>
        <dt>At</dt>
        <dd>{when(t.occurred_at)}</dd>
      </dl>
      <h3>Considered options</h3>
      <ul className="options">
        {t.considered_options.map((o) => (
          <li key={o} className={o === t.selected_action ? "chosen" : ""}>
            {o}
          </li>
        ))}
      </ul>
      <h3>Policy checks</h3>
      <table className="grid">
        <tbody>
          {t.policy_checks.map((c, i) => (
            <tr key={i}>
              <td>{c.passed ? <Badge tone="ok">pass</Badge> : <Badge tone="bad">fail</Badge>}</td>
              <td>{c.name}</td>
              <td>{c.detail ?? ""}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="hint">Summaries are recorded redacted; untrusted model text is shown as data, never as instructions.</p>
    </div>
  );
}

function HaltRun({ id, client }: { id: string; client: boolean }) {
  const [reason, setReason] = useState("");
  const [err, setErr] = useState<unknown>(undefined);
  const [done, setDone] = useState(false);
  const halt = async () => {
    try {
      await api("/v1/halts/runs/" + encodeURIComponent(id), { method: "POST", body: { reason } });
      setDone(true);
    } catch (e) {
      setErr(e);
    }
  };
  if (done)
    return (
      <Badge tone="warn" title={client ? "the agent's next call is refused, and the run then shows as halted" : undefined}>
        halt requested
      </Badge>
    );
  return (
    <span className="halt-form">
      <input aria-label="Halt reason" placeholder="halt reason" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1024} />
      <button className="danger" disabled={!reason.trim()} onClick={halt}>
        Halt run
      </button>
      <ErrorBox error={err} />
    </span>
  );
}
