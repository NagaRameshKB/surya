import { api, usd, type Agent } from "../api.ts";
import { Badge, ErrorBox, Section, short, useLoad, when } from "../components.tsx";

const tone = { registered: "ok", unregistered: "warn", retired: "", unverified: "bad" } as const;

// Agents lists every agent of this environment with its registration record: who owns it, what
// it is for, its tools and its budget. Records change only through a signed release from Git.
export function Agents() {
  const agents = useLoad(() => api<{ agents: Agent[] }>("/v1/registry/agents"), []);
  return (
    <Section title="Agents in this environment">
      <ErrorBox error={agents.error} />
      <p className="hint">
        Each record comes from the agent&apos;s file in its team&apos;s repository. An environment that requires registration refuses every other agent and holds each one to its
        record: its tools, its budget and its run limits. An environment that only reports lets agents work as before.
      </p>
      <table className="grid" data-testid="agents">
        <thead>
          <tr>
            <th>Agent</th>
            <th>Owner</th>
            <th>Purpose</th>
            <th>Tools</th>
            <th>Budget and limits</th>
            <th>Released from</th>
          </tr>
        </thead>
        <tbody>
          {(agents.data?.agents ?? []).map((a) => (
            <AgentRow key={a.agent} a={a} />
          ))}
        </tbody>
      </table>
      {agents.data?.agents.length === 0 ? <p className="empty">No agents have been released here.</p> : null}
    </Section>
  );
}

function AgentRow({ a }: { a: Agent }) {
  return (
    <tr>
      <td>
        <strong>{a.agent}</strong>
        <div>
          <Badge tone={tone[a.status]}>{a.status}</Badge>
          {a.runtime === "external" ? <Badge tone="info">external</Badge> : null}
        </div>
        {a.missing?.length ? <small>Missing: {a.missing.join(", ")}</small> : null}
        {a.status === "unverified" ? <small>The stored record was changed outside a release, so its content is hidden.</small> : null}
      </td>
      <td>
        {a.owner?.team}
        <div>
          <small>{a.owner?.contact}</small>
        </div>
      </td>
      <td>{a.purpose}</td>
      <td>
        {a.tools.map((t) => (
          <div key={t.tool}>
            <code>{t.tool}</code> {t.force_hitl ? <Badge tone="warn">approval</Badge> : null}
          </div>
        ))}
        {(a.local_tools ?? []).map((t) => (
          <div key={t}>
            <code>{t}</code> <Badge>not controlled</Badge>
          </div>
        ))}
      </td>
      <td>
        {a.budget ? (
          <div>
            {usd(a.budget.monthly_limit_micro_usd)} a month, {usd(a.budget.per_run_limit_micro_usd)} a run
          </div>
        ) : null}
        {a.limits ? (
          <small>
            {a.limits.max_run_minutes} min, {a.limits.max_tool_calls} tool calls a run
          </small>
        ) : null}
      </td>
      <td>
        {a.pack} {a.commit_sha ? <code>{short(a.commit_sha, 10)}</code> : null}
        {a.artifact ? (
          <div>
            version <code>{short(a.artifact.version, 19)}</code>{" "}
            <a href={a.artifact.review_url} target="_blank" rel="noopener noreferrer">
              code review
            </a>
          </div>
        ) : null}
        <div>
          <small>{a.commit_sha ? when(a.deployed_at) : null}</small>
        </div>
      </td>
    </tr>
  );
}
