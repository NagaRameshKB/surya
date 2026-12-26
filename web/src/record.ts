// Pure helpers for the registration form and for editing budgets and environments (no DOM).
import type { Environment } from "./api.ts";

export type RecordForm = {
  name: string;
  external: boolean;
  purpose: string;
  team: string;
  contact: string;
  operators: string; // separated by spaces, commas or lines, like every list here
  tools: Record<string, boolean>; // tool -> always ask a person first
  otherTools: string;
  localTools: string;
  prompt: string; // built-in agents
  version: string; // external agents
  reviewURL: string;
  monthly: string; // US dollars
  perRun: string;
  minutes: string;
  calls: string;
};

export const emptyRecord: RecordForm = {
  name: "", external: true, purpose: "", team: "", contact: "", operators: "", tools: {}, otherTools: "", localTools: "",
  prompt: "", version: "", reviewURL: "", monthly: "100", perRun: "1", minutes: "60", calls: "200",
};

const items = (s: string): string[] => [...new Set(s.split(/[\s,]+/).filter(Boolean))];

// micro turns an amount in dollars into micro-dollars; undefined if it is none.
export function micro(usd: string): number | undefined {
  return /^\d{1,9}(\.\d{1,6})?$/.test(usd.trim()) ? Math.round(Number(usd) * 1e6) : undefined;
}

function whole(s: string, max: number): number | undefined {
  const n = /^\d{1,6}$/.test(s.trim()) ? Number(s) : 0;
  return n >= 1 && n <= max ? n : undefined;
}

const NAME = /^[a-z0-9][a-z0-9-]{0,62}$/;

// problems lists what agent.v1 would refuse, in the words of the form. The release checks it again.
export function problems(f: RecordForm): string[] {
  const out: string[] = [];
  const need = (ok: unknown, what: string) => {
    if (!ok) out.push(what);
  };
  const size = f.purpose.trim().length;
  need(NAME.test(f.name), "Name: small letters, digits and dashes.");
  need(size >= 10 && size <= 500, "Purpose: 10 to 500 characters.");
  need(NAME.test(f.team), "Team: small letters, digits and dashes.");
  need(f.contact.trim().length >= 3 && f.contact.length <= 200, "Contact: an address or a channel.");
  const ops = items(f.operators);
  need(ops.length >= 1 && ops.length <= 100 && ops.every((o) => /^[^\s#]{1,255}$/.test(o)), "Operators: at least one login.");
  need(items(f.otherTools).every((t) => /^[^/]+\/[^/]+$/.test(t)), "Other tools: written as server/tool.");
  if (f.external) {
    need(items(f.localTools).every((t) => /^[A-Za-z0-9_-]{1,64}$/.test(t)), "Tools it runs itself: letters, digits, dashes and underscores.");
    need(/^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$/.test(f.version), "Version: an image digest, a commit or a release number.");
    need(/^https:\/\/\S{1,500}$/.test(f.reviewURL), "Code review: a link that starts with https://.");
  } else {
    need(/^prompts\/[a-z0-9_./-]+$/.test(f.prompt), "System prompt: a file under prompts/ in the pack.");
  }
  const month = micro(f.monthly);
  const run = micro(f.perRun);
  need(month && run && run <= month, "Budget: amounts in US dollars, a run at most the month.");
  need(whole(f.minutes, 10080) && whole(f.calls, 100000), "Limits: at most 10080 minutes and 100000 tool calls.");
  return out;
}

// recordYAML writes the record. Free text is quoted as JSON, which YAML reads as it stands, so
// nothing typed into the form can add a field.
export function recordYAML(f: RecordForm): string {
  const q = (s: string) => JSON.stringify(s.trim());
  const tools = { ...Object.fromEntries(items(f.otherTools).map((t) => [t, false])), ...f.tools };
  const names = Object.keys(tools).sort();
  const lines = ["apiVersion: surya.dev/v1", "kind: Agent", `name: ${q(f.name)}`];
  if (f.external) lines.push("runtime: external");
  lines.push(`purpose: ${q(f.purpose)}`, "owner:", `  team: ${q(f.team)}`, `  contact: ${q(f.contact)}`, `  operators: ${JSON.stringify(items(f.operators))}`);
  if (!f.external) lines.push(`system_prompt: {ref: ${q(f.prompt)}}`);
  lines.push(names.length ? "tools:" : "tools: []");
  for (const t of names) {
    lines.push(`  - tool: ${q(t)}`);
    if (tools[t]) lines.push("    force_hitl: true");
  }
  if (f.external && items(f.localTools).length) lines.push(`local_tools: ${JSON.stringify(items(f.localTools))}`);
  lines.push(`budget: {monthly_limit_micro_usd: ${micro(f.monthly) ?? 0}, per_run_limit_micro_usd: ${micro(f.perRun) ?? 0}}`);
  lines.push(`limits: {max_run_minutes: ${whole(f.minutes, 10080) ?? 0}, max_tool_calls: ${whole(f.calls, 100000) ?? 0}}`);
  if (f.external) lines.push("artifact:", `  version: ${q(f.version)}`, `  review_url: ${q(f.reviewURL)}`);
  return lines.join("\n") + "\n";
}

export type Place = { repository: string; branch: string; pack: string };

// gitHubLinks returns the page that creates the record's file, filled in, and the page that edits
// pack.yaml. The person is signed in at GitHub themselves: SURYA holds no credential for it.
export function gitHubLinks(p: Place, name: string, yaml: string): { create: string; pack: string } | undefined {
  const m = /^(?:(https:\/\/[A-Za-z0-9.-]+)\/)?([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+?)(?:\.git)?\/?$/.exec(p.repository.trim());
  if (!m || !p.branch.trim() || !NAME.test(name)) return undefined;
  const path = (s: string) => s.split("/").filter((x) => x && x !== "." && x !== "..").map(encodeURIComponent).join("/");
  const at = (verb: string, file: string) => `${m[1] ?? "https://github.com"}/${m[2]}/${verb}/${path(p.branch.trim())}/${path(p.pack.trim() + "/" + file)}`;
  return { create: `${at("new", "agents")}?${new URLSearchParams({ filename: name + ".yaml", value: yaml })}`, pack: at("edit", "pack.yaml") };
}

export type EnvironmentEdit = { monthly: string; perRun: string; required: boolean; strict: boolean };

// environmentDoc is the environment's whole document with the edit applied, or undefined if the
// amounts are none. PUT replaces the document, so every setting that is not edited is repeated.
// Only an edited month is sent: an environment without a limit is listed with 0, and sending
// that would set one.
export function environmentDoc(e: Environment, x: EnvironmentEdit): Record<string, unknown> | undefined {
  const monthly = micro(x.monthly);
  const perRun = micro(x.perRun);
  if (monthly === undefined || perRun === undefined) return undefined;
  return {
    apiVersion: "surya.dev/v1",
    kind: "Environment",
    name: e.name,
    environment_kind: e.environment_kind,
    policy_profile: x.strict ? "strict" : e.policy_profile === "strict" ? "default" : e.policy_profile,
    ...(e.secret_backend ? { secret_backend: e.secret_backend } : {}),
    mcp_endpoints: e.mcp_endpoints ?? [],
    budget: { ...(monthly === e.monthly_limit_micro_usd ? {} : { monthly_limit_micro_usd: monthly }), per_run_limit_micro_usd: perRun },
    agent_registration: x.required ? "required" : e.agent_registration,
    requires_approval_for_write: e.requires_approval_for_write,
    ...(e.promote_from ? { promote_from: e.promote_from } : {}),
    gate: { eval_required: e.eval_required, approvals_required: e.approvals_required, redteam_min_detection: e.redteam_min_detection },
  };
}
