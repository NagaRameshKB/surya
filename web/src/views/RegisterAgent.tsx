import { useState, type ReactNode } from "react";

import { api, type Tool } from "../api.ts";
import { Badge, ErrorBox, Section, useLoad } from "../components.tsx";
import { emptyRecord, gitHubLinks, problems, recordYAML, type Place, type RecordForm } from "../record.ts";

// RegisterAgent fills in an agent's record and hands it to GitHub, where the person proposes it
// with their own account. Nothing is sent to SURYA: the record counts once it is released.
export function RegisterAgent() {
  const [open, setOpen] = useState(false);
  return (
    <Section title="Register an agent" actions={<button onClick={() => setOpen(!open)}>{open ? "Close the form" : "Fill in a record"}</button>}>
      <p className="hint">The record is a file in your team&apos;s repository. This form writes it and opens GitHub with the file filled in; a release then brings it here.</p>
      {open ? <Form /> : null}
    </Section>
  );
}

function Form() {
  const [f, setF] = useState<RecordForm>(emptyRecord);
  const [place, setPlace] = useState<Place>({ repository: "", branch: "main", pack: "" });
  const tools = useLoad(() => api<{ tools: Tool[] }>("/v1/registry/tools"), []);
  const set = (part: Partial<RecordForm>) => setF({ ...f, ...part });
  const text = (label: string, key: keyof RecordForm, hint = "") => (
    <Field label={label} hint={hint}>
      <input aria-label={label} value={f[key] as string} onChange={(e) => set({ [key]: e.target.value })} />
    </Field>
  );
  const where = (label: string, key: keyof Place, hint = "") => (
    <Field label={label} hint={hint}>
      <input aria-label={label} value={place[key]} onChange={(e) => setPlace({ ...place, [key]: e.target.value })} />
    </Field>
  );
  const pick = (name: string, mode: "off" | "on" | "ask") => {
    const next = { ...f.tools };
    delete next[name];
    if (mode !== "off") next[name] = mode === "ask";
    set({ tools: next });
  };
  const wrong = problems(f);
  const yaml = recordYAML(f);
  const links = gitHubLinks(place, f.name, yaml);
  const ready = wrong.length === 0 && links !== undefined;
  return (
    <div data-testid="register-form">
      <div className="record-form">
        {text("Name", "name", "small letters, digits and dashes")}
        <Field label="Who runs it">
          <select aria-label="Who runs it" value={f.external ? "external" : "builtin"} onChange={(e) => set({ external: e.target.value === "external" })}>
            <option value="external">Our team, in our own framework</option>
            <option value="builtin">SURYA</option>
          </select>
        </Field>
        {text("Purpose", "purpose", "what it does and for whom")}
        {text("Team", "team")}
        {text("Contact", "contact", "who answers when it misbehaves")}
        {text("Operators", "operators", "logins of everyone who builds or launches it; they cannot approve its actions")}
        {f.external ? text("Version", "version", "the image digest, commit or release that was reviewed") : text("System prompt", "prompt", "a file such as prompts/refunds.md")}
        {f.external ? text("Code review", "reviewURL", "link to the review of that version") : null}
        {f.external ? text("Tools it runs itself", "localTools", "SURYA does not control these") : null}
        {text("Budget for a month, US dollars", "monthly")}
        {text("Most for one run, US dollars", "perRun")}
        {text("Longest run, minutes", "minutes")}
        {text("Most tool calls in a run", "calls")}
      </div>
      <h3>Tools</h3>
      <ErrorBox error={tools.error} />
      <table className="grid" data-testid="register-tools">
        <tbody>
          {(tools.data?.tools ?? []).map((t) => (
            <tr key={t.name}>
              <td>
                <code>{t.name}</code> {t.destructive ? <Badge tone="bad">destructive</Badge> : <Badge>{t.access_mode}</Badge>}
              </td>
              <td>
                <select aria-label={"Use " + t.name} value={!(t.name in f.tools) ? "off" : f.tools[t.name] ? "ask" : "on"} onChange={(e) => pick(t.name, e.target.value as "off" | "on" | "ask")}>
                  <option value="off">does not use it</option>
                  <option value="on">uses it{t.requires_hitl ? ", a person approves each call" : ""}</option>
                  <option value="ask">uses it, always ask a person first</option>
                </select>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="record-form">
        {text("Other tools", "otherTools", "not released here yet, as server/tool")}
        {where("Repository", "repository", "such as acme/agents, or its full https address")}
        {where("Branch", "branch")}
        {where("Pack folder", "pack", "the folder that holds pack.yaml")}
      </div>
      {wrong.length ? (
        <ul className="hint" data-testid="register-problems">
          {wrong.map((w) => (
            <li key={w}>{w}</li>
          ))}
        </ul>
      ) : null}
      <pre data-testid="register-yaml">{yaml}</pre>
      {ready ? (
        <ol>
          <li>
            <a href={links.create} target="_blank" rel="noopener noreferrer">
              Create the file on GitHub
            </a>
          </li>
          <li>
            Add <code>agents/{f.name}.yaml</code> to the list of agents{" "}
            <a href={links.pack} target="_blank" rel="noopener noreferrer">
              in pack.yaml
            </a>
            , on the same branch.
          </li>
          <li>{f.external ? "Once it is released, a tenant admin connects the agent's login." : "Merge it. The release does the rest."}</li>
        </ol>
      ) : (
        <p className="hint">The link to GitHub appears when the record and the repository are filled in.</p>
      )}
    </div>
  );
}

function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label>
      {label}
      {children}
      {hint ? <small>{hint}</small> : null}
    </label>
  );
}
