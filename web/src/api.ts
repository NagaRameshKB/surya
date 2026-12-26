import { getToken } from "./auth.ts";

export type Run = {
  id: string;
  agent: string;
  kind?: "workflow" | "client"; // client: registered by an outside agent (OSS-03)
  requested_by: string;
  launched_by?: string; // the person behind a client run, if one was named
  state: string;
  step: string;
  plan: string[];
  proposed: string[];
  sentinel_score: number;
  detail: string;
  started_at: string;
  updated_at: string;
  finished_at?: string;
};

export type Check = { name: string; passed: boolean; detail?: string };

export type Trace = {
  seq: number;
  trace_id: string;
  span_id: string;
  kind: "plan" | "guard" | "tool" | "answer" | "state";
  reasoning_summary: string;
  considered_options: string[];
  selected_action: string;
  confidence: number;
  policy_checks: Check[];
  input_trust: string;
  occurred_at: string;
};

export type Metrics = {
  window_seconds: number;
  runs_by_state: Record<string, number>;
  success_rate: number | null;
  active_runs: number;
  avg_sentinel_score: number;
  llm_calls: number;
  cache_hits: number;
  cache_hit_rate: number | null;
  cost_micro_usd: number;
  budget_limit_micro_usd: number | null;
  budget_spent_micro_usd: number;
  pending_approvals: number;
  halt_events: number;
};

export type Approval = {
  id: string;
  server: string;
  tool: string;
  args_sha256: string;
  requested_by: string;
  agent?: string;
  launched_by?: string;
  run_id?: string;
  status: string;
  decided_by?: string;
  reason?: string;
  created_at: string;
  expires_at: string;
  args: Record<string, unknown>;
  args_redacted?: boolean; // true unless the caller may decide approvals here
};

export type Tool = {
  name: string;
  server: string;
  access_mode: "read" | "write";
  destructive: boolean;
  requires_hitl: boolean;
  status: string;
  key_id: string;
  digest: string;
};

export type Agent = {
  agent: string;
  status: "registered" | "unregistered" | "retired" | "unverified";
  missing?: string[];
  runtime: "builtin" | "external" | "unknown";
  purpose?: string;
  owner?: { team: string; contact: string; operators: string[] };
  tools: { tool: string; force_hitl: boolean }[];
  local_tools?: string[];
  budget?: { monthly_limit_micro_usd: number; per_run_limit_micro_usd: number };
  limits?: { max_run_minutes: number; max_tool_calls: number };
  artifact?: { version: string; review_url: string };
  pack?: string;
  commit_sha?: string;
  deployed_at: string;
  review?: { state: "ok" | "due" | "expired" | "none"; reviewer?: string; reviewed_at?: string; expires_at?: string };
};

// AgentStop is an agent's off switch in force; stopped_by is empty if the stop does not verify.
export type AgentStop = { agent: string; reason: string; stopped_by: string; stopped_at: string; automatic?: boolean };

// Unregistered is who would be refused (or is) once the environment requires registration.
export type Unregistered = {
  agent_registration: "report" | "required";
  window_days: number;
  logins: {
    issuer: string;
    subject: string;
    agents: string[];
    tools: string[];
    model_calls: number;
    spent_micro_usd: number;
    last_use: string;
    draft: string;
  }[];
};

export type Environment = {
  id: string;
  name: string;
  environment_kind: string;
  requires_approval_for_write: boolean;
  policy_profile: string;
  secret_backend: string;
  mcp_endpoints: string[];
  monthly_limit_micro_usd: number;
  per_run_limit_micro_usd: number;
  promote_from?: string;
  eval_required: boolean;
  approvals_required: number;
  redteam_min_detection: number;
  agent_registration: "report" | "required";
};

// AgentBudget is one agent's month here: the reviewed limit is the most it can be set to.
export type AgentBudget = { reviewed_limit_micro_usd: number; limit_micro_usd: number; spent_micro_usd: number; reserved_micro_usd: number; set_by?: string };

export type Release = { id: string; environment_id: string; digest: string; commit_sha: string; action: string; released_at: string; actor?: string; pack: string; current: boolean };

export type Promotion = {
  id: string;
  environment_id: string;
  source_environment_id: string;
  digest: string;
  requested_by: string;
  status: string;
  approvals: number;
  approvals_required: number;
  expires_at: string;
  review_agents: string[]; // agents that take a security review first
  reviewed_by?: string;
  rejected_by?: string;
  reason?: string;
};

export type AgentReview = {
  agent: string;
  needed: boolean;
  why?: string;
  changes: { what: string; before?: string; after?: string; needs_review: boolean }[];
  record: Pick<Agent, "runtime" | "purpose" | "owner" | "local_tools" | "artifact">;
  prompt: string;
  tools: { name: string; description: string; access_mode: string; destructive: boolean; requires_hitl: boolean; hosts: string[]; shared: boolean }[];
  last_review?: { reviewer: string; reviewed_at: string };
};

export type LiveReview = AgentReview & { digest: string };

export type ReviewPage = {
  promotion: Promotion;
  agents: AgentReview[];
  evaluation?: { passed: boolean; cases_passed: number; cases_total: number; redteam_caught: number; redteam_total: number; finished_at: string };
};

export class APIError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

export async function api<T>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
  const headers: Record<string, string> = { Authorization: "Bearer " + getToken() };
  let body: string | undefined;
  if (init.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(init.body);
  }
  const res = await fetch(path, { method: init.method ?? "GET", headers, body });
  const text = await res.text();
  let data: unknown = undefined;
  try {
    data = text ? JSON.parse(text) : undefined;
  } catch {
    data = undefined;
  }
  if (!res.ok && res.status !== 422) {
    const msg = (data as { error?: { message?: string } } | undefined)?.error?.message ?? (res.statusText || "request failed"); // HTTP/2 has no status text
    throw new APIError(res.status, msg);
  }
  return data as T;
}

export const usd = (micro: number | null | undefined): string =>
  micro === null || micro === undefined ? "—" : "$" + (micro / 1e6).toFixed(micro < 10000 ? 4 : 2);

export const pct = (r: number | null | undefined): string => (r === null || r === undefined ? "—" : (r * 100).toFixed(1) + "%");
