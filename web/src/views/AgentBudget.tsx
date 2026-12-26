import { useState } from "react";

import { api, usd, type AgentBudget } from "../api.ts";
import { ErrorBox, Subject } from "../components.tsx";
import { micro } from "../record.ts";

// AgentBudgetEditor shows what the agent spent this month and lets a tenant admin lower its limit
// in this environment. More than the reviewed limit takes a release.
export function AgentBudgetEditor({ agent }: { agent: string }) {
  const [b, setB] = useState<AgentBudget | undefined>(undefined);
  const [limit, setLimit] = useState("");
  const [err, setErr] = useState<unknown>(undefined);
  const path = "/v1/agents/" + encodeURIComponent(agent) + "/budget";
  const load = async (body?: { limit_micro_usd: number }) => {
    try {
      const got = await api<AgentBudget>(path, body ? { method: "PUT", body } : {});
      setB(got);
      setLimit(String(got.limit_micro_usd / 1e6));
      setErr(undefined);
    } catch (e) {
      setErr(e);
    }
  };
  if (!b) {
    return (
      <div>
        <button onClick={() => void load()}>This month</button>
        <ErrorBox error={err} />
      </div>
    );
  }
  const want = micro(limit);
  const ok = want !== undefined && want <= b.reviewed_limit_micro_usd && want !== b.limit_micro_usd;
  return (
    <div data-testid={"budget-" + agent}>
      {usd(b.spent_micro_usd)} spent of {usd(b.limit_micro_usd)}
      {b.set_by ? (
        <div>
          <small>
            Lowered by <Subject sub={b.set_by} />; reviewed: {usd(b.reviewed_limit_micro_usd)}
          </small>
        </div>
      ) : null}
      <span className="decide">
        <input aria-label={"Month limit for " + agent} value={limit} onChange={(e) => setLimit(e.target.value)} />
        <button disabled={!ok} onClick={() => void load({ limit_micro_usd: want! })}>
          Set limit
        </button>
      </span>
      <small>US dollars, at most the reviewed {usd(b.reviewed_limit_micro_usd)}.</small>
      <ErrorBox error={err} />
    </div>
  );
}
