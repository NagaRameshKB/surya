import { useState } from "react";

import { api, usd, type Environment } from "../api.ts";
import { Badge, ErrorBox } from "../components.tsx";
import { environmentDoc, type EnvironmentEdit } from "../record.ts";

const dollars = (micro: number) => String(micro / 1e6);

// EnvironmentRow shows one environment and lets a tenant admin change its budget, make it strict
// and close it to unregistered agents. The server decides who may; opening one again takes two
// admins and is not offered here.
export function EnvironmentRow({ e, saved }: { e: Environment; saved: () => void }) {
  const [edit, setEdit] = useState<EnvironmentEdit | undefined>(undefined);
  const [err, setErr] = useState<unknown>(undefined);
  const start = () => setEdit({ monthly: dollars(e.monthly_limit_micro_usd), perRun: dollars(e.per_run_limit_micro_usd), required: e.agent_registration === "required", strict: e.policy_profile === "strict" });
  const doc = edit ? environmentDoc(e, edit) : undefined;
  const save = async () => {
    try {
      await api("/v1/environments/" + encodeURIComponent(e.name), { method: "PUT", body: doc });
      setErr(undefined);
      setEdit(undefined);
      saved();
    } catch (x) {
      setErr(x);
    }
  };
  return (
    <>
      <tr>
        <td>{e.name}</td>
        <td>{e.environment_kind}</td>
        <td>{e.policy_profile === "strict" ? <Badge tone="warn">strict</Badge> : e.policy_profile}</td>
        <td>{(e.mcp_endpoints ?? []).join(", ") || "—"}</td>
        <td>{e.secret_backend || "—"}</td>
        <td>{usd(e.monthly_limit_micro_usd)}</td>
        <td>{e.per_run_limit_micro_usd ? usd(e.per_run_limit_micro_usd) : "—"}</td>
        <td>{e.promote_from ?? "—"}</td>
        <td>{e.agent_registration === "required" ? <Badge tone="ok">required</Badge> : <Badge tone="warn">not required</Badge>}</td>
        <td>
          <button onClick={() => (edit ? setEdit(undefined) : start())}>{edit ? "Cancel" : "Edit " + e.name}</button>
        </td>
      </tr>
      {edit ? (
        <tr data-testid={"edit-" + e.name}>
          <td colSpan={10}>
            <div className="record-form">
              <label>
                Budget for a month, US dollars
                <input value={edit.monthly} onChange={(x) => setEdit({ ...edit, monthly: x.target.value })} />
              </label>
              <label>
                Most for one run, US dollars (0: no limit of its own)
                <input value={edit.perRun} onChange={(x) => setEdit({ ...edit, perRun: x.target.value })} />
              </label>
              <label className="check">
                <input type="checkbox" checked={edit.strict} onChange={(x) => setEdit({ ...edit, strict: x.target.checked })} />
                Strict: every write waits for a person and every change needs a second factor
              </label>
              <label className="check">
                <input type="checkbox" checked={edit.required} disabled={e.agent_registration === "required"} onChange={(x) => setEdit({ ...edit, required: x.target.checked })} />
                Only registered agents may work here
              </label>
            </div>
            {edit.required && e.agent_registration !== "required" ? (
              <p className="hint">Unregistered logins are refused within 10 seconds. The Agents page lists who that is. Going back takes two tenant admins, and is never possible in production.</p>
            ) : null}
            <button className="primary" disabled={!doc} onClick={() => void save()}>
              Save
            </button>
            <ErrorBox error={err} />
          </td>
        </tr>
      ) : null}
    </>
  );
}
