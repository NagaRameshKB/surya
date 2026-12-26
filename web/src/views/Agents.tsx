import { Fragment, useState } from "react";

import { api, usd, type Agent, type AgentStop, type Unregistered } from "../api.ts";
import { uiConfig } from "../auth.ts";
import { Badge, ErrorBox, Section, short, Subject, useLoad, when } from "../components.tsx";
import { AgentBudgetEditor } from "./AgentBudget.tsx";
import { AgentSwitch } from "./AgentSwitch.tsx";
import { RegisterAgent } from "./RegisterAgent.tsx";
import { RenewReview } from "./SecurityReview.tsx";

const tone = { registered: "ok", unregistered: "warn", retired: "", unverified: "bad" } as const;

// Agents lists every agent of this environment with its registration record: who owns it, what
// it is for, its tools and its budget. Records change only through a signed release from Git.
export function Agents() {
  const agents = useLoad(() => api<{ agents: Agent[] }>("/v1/registry/agents"), []);
  const cfg = useLoad(uiConfig, []); // budgets are set where releases are managed
  const stops = useLoad(() => api<{ agents: AgentStop[] }>("/v1/halts/agents"), [], 5000);
  return (
    <>
      <Section title="Agents in this environment">
        <ErrorBox error={agents.error ?? stops.error} />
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
              <th>Off switch</th>
            </tr>
          </thead>
          <tbody>
            {(agents.data?.agents ?? []).map((a) => (
              <AgentRow key={a.agent} a={a} budgets={cfg.data?.releases === true} stop={stops.data?.agents.find((s) => s.agent === a.agent)} changed={stops.reload} renewed={agents.reload} />
            ))}
          </tbody>
        </table>
        {agents.data?.agents.length === 0 ? <p className="empty">No agents have been released here.</p> : null}
      </Section>
      <RegisterAgent />
      <UnregisteredLogins />
    </>
  );
}

const reviewTone = { ok: "ok", due: "warn", expired: "bad", none: "bad" } as const;

// Review says how the agent's security review in production stands.
function Review({ r }: { r: NonNullable<Agent["review"]> }) {
  const text = { ok: "security review", due: "review ends soon", expired: "review expired", none: "not reviewed" }[r.state];
  return (
    <div>
      <Badge tone={reviewTone[r.state]}>{text}</Badge>
      {r.reviewer ? (
        <small>
          by <Subject sub={r.reviewer} />, until {when(r.expires_at)}
        </small>
      ) : null}
      {r.state === "expired" || r.state === "none" ? <small>New runs are refused where registration is required.</small> : null}
    </div>
  );
}

function AgentRow({ a, stop, budgets, changed, renewed }: { a: Agent; budgets: boolean; stop?: AgentStop; changed: () => void; renewed: () => void }) {
  const [open, setOpen] = useState(false);
  return (
    <Fragment>
      <tr>
        <td>
          <strong>{a.agent}</strong>
          <div>
            <Badge tone={tone[a.status]}>{a.status}</Badge>
            {a.runtime === "external" ? <Badge tone="info">external</Badge> : null}
          </div>
          {a.review ? <Review r={a.review} /> : null}
          {a.review && a.review.state !== "ok" ? <button onClick={() => setOpen(!open)}>{open ? "Hide the review" : "Review it"}</button> : null}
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
          {budgets && a.budget && a.status === "registered" ? <AgentBudgetEditor agent={a.agent} /> : null}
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
        <td>
          <AgentSwitch agent={a.agent} stop={stop} changed={changed} />
        </td>
      </tr>
      {open ? (
        <tr>
          <td colSpan={7}>
            <RenewReview
              agent={a.agent}
              done={() => {
                setOpen(false);
                renewed();
              }}
            />
          </td>
        </tr>
      ) : null}
    </Fragment>
  );
}

// UnregisteredLogins shows who acts here without a registered agent, so that an admin knows whom
// requiring registration would stop, and gives each team a draft of its record.
function UnregisteredLogins() {
  const list = useLoad(() => api<Unregistered>("/v1/registry/unregistered"), []);
  const u = list.data;
  if (!u) return <ErrorBox error={list.error} />;
  const open = u.agent_registration === "report";
  return (
    <Section title="Logins without a registered agent">
      {open ? (
        <p className="hint">
          <Badge tone="warn">not required yet</Badge> This environment lets every login act. Once it requires registration, the logins below are refused.
        </p>
      ) : (
        <p className="hint">This environment refuses these logins. They acted here in the last {u.window_days} days.</p>
      )}
      <table className="grid" data-testid="unregistered">
        <thead>
          <tr>
            <th>Login</th>
            <th>Names it used</th>
            <th>Tools it called</th>
            <th>Model calls</th>
            <th>Last use</th>
            <th>Draft record</th>
          </tr>
        </thead>
        <tbody>
          {u.logins.map((l) => (
            <tr key={l.issuer + "#" + l.subject}>
              <td>
                <Subject sub={l.subject} />
              </td>
              <td>{l.agents.join(", ")}</td>
              <td>
                {l.tools.map((t) => (
                  <div key={t}>
                    <code>{t}</code>
                  </div>
                ))}
              </td>
              <td>
                {l.model_calls} ({usd(l.spent_micro_usd)})
              </td>
              <td>{when(l.last_use)}</td>
              <td>
                <details>
                  <summary>Show</summary>
                  <pre>{l.draft}</pre>
                </details>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {u.logins.length === 0 ? <p className="empty">Every login of the last {u.window_days} days belongs to a registered agent.</p> : null}
    </Section>
  );
}
