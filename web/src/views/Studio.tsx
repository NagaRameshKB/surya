import { useState } from "react";
import { api, usd, type Agent, type Environment, type Tool } from "../api.ts";
import { Badge, ErrorBox, Section, short, useLoad, when } from "../components.tsx";
import { changed, collect, findManifest, getTopLevel, setTopLevel, type RiskField } from "../draft.ts";

type Validation = { valid: boolean; errors?: string[]; tools?: { name: string; access_mode: string; destructive: boolean; requires_hitl: boolean }[]; agents?: { name: string; tools: { tool: string; force_hitl: boolean }[] }[]; eval_cases?: number };

// Studio shows what is deployed (read-only: risk changes only through Git and a signed
// release) and edits a local draft of the pack that the server validates without storing.
export function Studio() {
  const tools = useLoad(() => api<{ tools: Tool[] }>("/v1/registry/tools"), []);
  const agents = useLoad(() => api<{ agents: Agent[] }>("/v1/registry/agents"), []);
  const envs = useLoad(() => api<{ environments: Environment[] }>("/v1/environments"), []);
  return (
    <>
      <Section title="Tools in this environment (signed registry)">
        <ErrorBox error={tools.error} />
        <table className="grid" data-testid="registry-tools">
          <thead>
            <tr>
              <th>Tool</th>
              <th>Server</th>
              <th>Access</th>
              <th>Destructive</th>
              <th>Requires HITL</th>
              <th>Status</th>
              <th>Signed by</th>
            </tr>
          </thead>
          <tbody>
            {(tools.data?.tools ?? []).map((t) => (
              <tr key={t.name}>
                <td>
                  <code>{t.name}</code>
                </td>
                <td>{t.server}</td>
                <td>
                  <Toggle on={t.access_mode === "write"} label={t.access_mode} locked />
                </td>
                <td>
                  <Toggle on={t.destructive} label={t.destructive ? "yes" : "no"} locked />
                </td>
                <td>
                  <Toggle on={t.requires_hitl} label={t.requires_hitl ? "yes" : "no"} locked />
                </td>
                <td>{t.status === "active" ? <Badge tone="ok">active</Badge> : <Badge tone="bad">{t.status}</Badge>}</td>
                <td>
                  <code>{t.key_id}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="hint">Locked: risk comes only from the signed registry. Change it in a draft below, commit it, and release it.</p>
      </Section>
      <Section title="Agents deployed">
        <ErrorBox error={agents.error} />
        <table className="grid">
          <tbody>
            {(agents.data?.agents ?? []).map((a) => (
              <tr key={a.agent + a.commit_sha}>
                <td>{a.agent}</td>
                <td>
                  <code>{short(a.commit_sha, 10)}</code>
                </td>
                <td>
                  <code title={a.bundle_digest}>{short(a.bundle_digest, 19)}</code>
                </td>
                <td>{when(a.deployed_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Section>
      <Section title="Environments: routing, policy and budgets">
        <ErrorBox error={envs.error} />
        <table className="grid" data-testid="environments">
          <thead>
            <tr>
              <th>Name</th>
              <th>Kind</th>
              <th>Policy profile</th>
              <th>MCP allowlist</th>
              <th>Secret backend</th>
              <th>Monthly budget</th>
              <th>Per-run cap</th>
              <th>Promotes from</th>
            </tr>
          </thead>
          <tbody>
            {(envs.data?.environments ?? []).map((e) => (
              <tr key={e.id}>
                <td>{e.name}</td>
                <td>{e.environment_kind}</td>
                <td>{e.policy_profile === "strict" ? <Badge tone="warn">strict</Badge> : e.policy_profile}</td>
                <td>{(e.mcp_endpoints ?? []).join(", ") || "—"}</td>
                <td>{e.secret_backend || "—"}</td>
                <td>{usd(e.monthly_limit_micro_usd)}</td>
                <td>{e.per_run_limit_micro_usd ? usd(e.per_run_limit_micro_usd) : "—"}</td>
                <td>{e.promote_from ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Section>
      <DraftEditor />
    </>
  );
}

function Toggle(props: { on: boolean; label: string; locked?: boolean; onChange?: () => void }) {
  return (
    <button type="button" role="switch" aria-checked={props.on} className={"toggle " + (props.on ? "on" : "off")} disabled={props.locked} onClick={props.onChange} title={props.locked ? "change through Git" : ""}>
      {props.label}
    </button>
  );
}

function DraftEditor() {
  const [packPath, setPackPath] = useState("domain-packs/core-ops-demo");
  const [orig, setOrig] = useState<Record<string, string>>({});
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [result, setResult] = useState<Validation | undefined>(undefined);
  const [err, setErr] = useState<unknown>(undefined);
  const pick = async (files: FileList | null) => {
    if (!files) return;
    const picked: Record<string, string> = {};
    for (const f of Array.from(files)) {
      const rel = (f.webkitRelativePath || f.name).split("/").slice(1).join("/");
      if (f.size < 1 << 20) picked[rel] = await f.text();
    }
    const d = collect(picked, packPath);
    setOrig(d);
    setDraft(d);
    setResult(undefined);
  };
  const validate = async (files = draft) => {
    setErr(undefined);
    try {
      setResult(await api<Validation>("/v1/studio/validate", { method: "POST", body: { pack_path: packPath, files } }));
    } catch (e) {
      setErr(e);
    }
  };
  const flip = (name: string, field: RiskField, value: string) => {
    const p = findManifest(draft, name);
    if (!p) return;
    const next = { ...draft, [p]: setTopLevel(draft[p], field, value) };
    setDraft(next);
    void validate(next);
  };
  const download = (p: string) => {
    const url = URL.createObjectURL(new Blob([draft[p]], { type: "text/yaml" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = p.split("/").pop()!;
    a.click();
    URL.revokeObjectURL(url);
  };
  const diff = changed(orig, draft);
  return (
    <Section title="Pack draft (validated, never stored)">
      <div className="draft-load">
        <label>
          Pack path <input aria-label="Pack path" value={packPath} onChange={(e) => setPackPath(e.target.value)} />
        </label>
        <label className="file">
          Load repository folder
          <input type="file" aria-label="Repository folder" multiple {...({ webkitdirectory: "" } as object)} onChange={(e) => void pick(e.target.files)} />
        </label>
        <button disabled={Object.keys(draft).length === 0} onClick={() => void validate()}>
          Validate
        </button>
      </div>
      <ErrorBox error={err} />
      {result && !result.valid ? (
        <div className="error" role="alert" data-testid="draft-errors">
          {(result.errors ?? []).join("\n")}
        </div>
      ) : null}
      {result?.valid ? (
        <>
          <p>
            <Badge tone="ok">valid</Badge> {result.agents?.length} agents, {result.tools?.length} tools, {result.eval_cases} eval cases
          </p>
          <table className="grid" data-testid="draft-tools">
            <tbody>
              {(result.tools ?? []).map((t) => {
                const p = findManifest(draft, t.name);
                const hitl = p ? getTopLevel(draft[p], "requires_hitl") === "true" : t.requires_hitl;
                return (
                  <tr key={t.name}>
                    <td>
                      <code>{t.name}</code>
                    </td>
                    <td>
                      <Toggle on={t.access_mode === "write"} label={t.access_mode} onChange={() => flip(t.name, "access_mode", t.access_mode === "write" ? "read" : "write")} />
                    </td>
                    <td>
                      <Toggle on={t.destructive} label={t.destructive ? "destructive" : "safe"} onChange={() => flip(t.name, "destructive", String(!t.destructive))} />
                    </td>
                    <td>
                      <Toggle on={hitl} label={hitl ? "HITL" : "no HITL"} onChange={() => flip(t.name, "requires_hitl", String(!hitl))} />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </>
      ) : null}
      {diff.length > 0 ? (
        <div className="changed" data-testid="draft-changed">
          <h3>Changed files: commit these, then release through GitHub</h3>
          <ul>
            {diff.map((p) => (
              <li key={p}>
                <code>{packPath + "/" + p}</code> <button onClick={() => download(p)}>Download</button>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </Section>
  );
}
