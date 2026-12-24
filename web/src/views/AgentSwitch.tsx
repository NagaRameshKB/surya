import { useState } from "react";

import { api, type AgentStop } from "../api.ts";
import { whoResumes } from "../auth.ts";
import { Badge, ErrorBox, Subject, when } from "../components.tsx";

// AgentSwitch stops one agent in this environment, or lets a second person resume it. The server
// decides who may do either.
export function AgentSwitch({ agent, stop, changed }: { agent: string; stop?: AgentStop; changed: () => void }) {
  const [reason, setReason] = useState("");
  const [err, setErr] = useState<unknown>(undefined);
  const send = async () => {
    try {
      await api("/v1/halts/agents/" + encodeURIComponent(agent) + (stop ? "/resume" : ""), { method: "POST", body: { reason } });
      setReason("");
      setErr(undefined);
      changed();
    } catch (e) {
      setErr(e);
    }
  };
  const verb = stop ? "Resume" : "Stop";
  return (
    <div data-testid={"switch-" + agent}>
      {stop ? (
        <div>
          <Badge tone="bad">stopped</Badge> {stop.reason}
          {stop.stopped_by ? (
            <div>
              <small>
                <Subject sub={stop.stopped_by} />, {when(stop.stopped_at)}. {whoResumes(stop)}
              </small>
            </div>
          ) : (
            <div>
              <small>Nobody signed this stop. Stop the agent again before resuming it.</small>
            </div>
          )}
        </div>
      ) : null}
      <span className="halt-form">
        <input aria-label={verb + " reason for " + agent} placeholder={verb.toLowerCase() + " reason"} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1024} />
        <button className={stop ? "" : "danger"} disabled={!reason.trim()} onClick={send}>
          {verb}
        </button>
      </span>
      <ErrorBox error={err} />
    </div>
  );
}
