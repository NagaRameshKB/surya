import { strict as assert } from "node:assert";
import { test } from "node:test";
import type { Environment } from "../src/api.ts";
import { emptyRecord, environmentDoc, gitHubLinks, micro, problems, recordYAML, type RecordForm } from "../src/record.ts";

const good: RecordForm = {
  ...emptyRecord, name: "refunds", purpose: "Proposes refunds to customers.", team: "payments", contact: "pay@example.com", operators: "u-1, u-2 u-1",
  tools: { "pay/refund": true, "pay/read": false }, otherTools: "crm/lookup", localTools: "calculate_tax", version: "v1.4.0", reviewURL: "https://github.com/acme/refunds/pull/88",
};

test("a record is written as agent.v1", () => {
  assert.deepEqual(problems(good), []);
  assert.equal(recordYAML(good), `apiVersion: surya.dev/v1
kind: Agent
name: "refunds"
runtime: external
purpose: "Proposes refunds to customers."
owner:
  team: "payments"
  contact: "pay@example.com"
  operators: ["u-1","u-2"]
tools:
  - tool: "crm/lookup"
  - tool: "pay/read"
  - tool: "pay/refund"
    force_hitl: true
local_tools: ["calculate_tax"]
budget: {monthly_limit_micro_usd: 100000000, per_run_limit_micro_usd: 1000000}
limits: {max_run_minutes: 60, max_tool_calls: 200}
artifact:
  version: "v1.4.0"
  review_url: "https://github.com/acme/refunds/pull/88"
`);
  const builtin = recordYAML({ ...good, external: false, prompt: "prompts/r.md", tools: {}, otherTools: "" });
  assert.match(builtin, /system_prompt: \{ref: "prompts\/r.md"\}\ntools: \[\]/);
  assert.doesNotMatch(builtin, /runtime|artifact|local_tools/);
});

test("typed text cannot add a field", () => {
  const y = recordYAML({ ...good, purpose: 'x"\nbudget: {monthly_limit_micro_usd: 9}', contact: "a: b # c" });
  assert.equal(y.match(/^budget:/gm)?.length, 1);
  assert.match(y, /contact: "a: b # c"/);
});

test("what agent.v1 refuses is named", () => {
  for (const [part, want] of [
    [{ name: "Refunds" }, /^Name/], [{ purpose: "short" }, /^Purpose/], [{ team: "" }, /^Team/], [{ contact: "" }, /^Contact/], [{ operators: " " }, /^Operators/],
    [{ operators: "iss#u" }, /^Operators/], [{ otherTools: "crm" }, /^Other tools/], [{ localTools: "a/b" }, /^Tools it runs/], [{ version: "" }, /^Version/],
    [{ reviewURL: "javascript:alert(1)" }, /^Code review/], [{ external: false }, /^System prompt/], [{ monthly: "0" }, /^Budget/], [{ perRun: "101" }, /^Budget/],
    [{ monthly: "1e9" }, /^Budget/], [{ minutes: "0" }, /^Limits/], [{ calls: "100001" }, /^Limits/],
  ] as [Partial<RecordForm>, RegExp][]) {
    const got = problems({ ...good, ...part });
    assert.equal(got.length, 1, JSON.stringify(part) + got.join());
    assert.match(got[0], want);
  }
  assert.equal(micro("0.000001"), 1);
  assert.equal(micro("1.1"), 1100000);
  assert.equal(micro("-1"), undefined);
});

test("the GitHub links carry the file and lead nowhere else", () => {
  const l = gitHubLinks({ repository: "acme/agents", branch: "release/v1", pack: "/packs/pay/" }, "refunds", "a: 1 & b\n")!;
  const u = new URL(l.create);
  assert.equal(u.origin + u.pathname, "https://github.com/acme/agents/new/release/v1/packs/pay/agents");
  assert.equal(u.searchParams.get("filename"), "refunds.yaml");
  assert.equal(u.searchParams.get("value"), "a: 1 & b\n");
  assert.equal(l.pack, "https://github.com/acme/agents/edit/release/v1/packs/pay/pack.yaml");
  assert.ok(gitHubLinks({ repository: "https://git.acme.example/pay/agents.git", branch: "main", pack: "" }, "r", "")!.pack.startsWith("https://git.acme.example/pay/agents/edit/main/pack.yaml"));
  for (const repository of ["", "acme", "javascript:alert(1)//a/b", "http://x.example/a/b", "https://x.example/a/b?c=d", "https://u:p@x.example/a/b", "a/b/c"]) {
    assert.equal(gitHubLinks({ repository, branch: "main", pack: "p" }, "r", ""), undefined, repository);
  }
  assert.doesNotMatch(gitHubLinks({ repository: "a/b", branch: "main", pack: "../../x?y#z" }, "r", "")!.pack, /\.\.|[?#]/);
});

test("editing an environment keeps every other setting", () => {
  const e: Environment = {
    id: "1", name: "qa", environment_kind: "testing", requires_approval_for_write: false, policy_profile: "default", secret_backend: "vault", mcp_endpoints: ["https://a.example"],
    monthly_limit_micro_usd: 0, per_run_limit_micro_usd: 5e6, promote_from: "dev", eval_required: true, approvals_required: 2, redteam_min_detection: 0.9, agent_registration: "report",
  };
  const same = { monthly: "0", perRun: "5", required: false, strict: false };
  const doc = {
    apiVersion: "surya.dev/v1", kind: "Environment", name: "qa", environment_kind: "testing", policy_profile: "default", secret_backend: "vault", mcp_endpoints: ["https://a.example"],
    budget: { per_run_limit_micro_usd: 5e6 }, agent_registration: "report", requires_approval_for_write: false, promote_from: "dev",
    gate: { eval_required: true, approvals_required: 2, redteam_min_detection: 0.9 },
  };
  assert.deepEqual(environmentDoc(e, same), doc);
  assert.deepEqual(environmentDoc(e, { monthly: "20", perRun: "1", required: true, strict: true }), {
    ...doc, policy_profile: "strict", agent_registration: "required", budget: { monthly_limit_micro_usd: 2e7, per_run_limit_micro_usd: 1e6 },
  });
  assert.equal(environmentDoc({ ...e, policy_profile: "strict" }, same)!.policy_profile, "default");
  assert.equal(environmentDoc({ ...e, agent_registration: "required" }, same)!.agent_registration, "required");
  assert.equal(environmentDoc(e, { ...same, monthly: "lots" }), undefined);
});
