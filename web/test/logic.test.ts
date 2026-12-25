import { strict as assert } from "node:assert";
import { test } from "node:test";
import { b64url, challenge, decodeClaims, displayClaims, scopeParam, subjectLabel, userLabel, whoResumes } from "../src/auth.ts";
import type { Release, Run, Trace } from "../src/api.ts";
import { deviations, layoutPlan } from "../src/dag.ts";
import { changed, collect, findManifest, getTopLevel, setTopLevel } from "../src/draft.ts";
import { currentDigests } from "../src/releases.ts";
import { route } from "../src/router.ts";
import { SSEParser } from "../src/sse.ts";

test("PKCE S256 matches RFC 7636 appendix B", async () => {
  assert.equal(await challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  assert.equal(b64url(new Uint8Array([251, 255])), "-_8");
});

test("claims are decoded for display, garbage yields none", () => {
  const payload = Buffer.from(JSON.stringify({ sub: "vic", surya_roles: ["viewer"] })).toString("base64url");
  assert.deepEqual(decodeClaims(`h.${payload}.s`), { sub: "vic", surya_roles: ["viewer"] });
  assert.deepEqual(decodeClaims("nope"), {});
  assert.deepEqual(decodeClaims("a.!!!.c"), {});
});

test("an automatic stop names the security reviewer", () => {
  assert.match(whoResumes({ automatic: true }), /security reviewer/);
  assert.match(whoResumes({}), /Someone else/);
});

test("sign-in scope is openid plus configured extras, once each", () => {
  assert.equal(scopeParam({ issuer: "i", client_id: "c" }), "openid");
  assert.equal(
    scopeParam({ issuer: "i", client_id: "c", scopes: ["groups", "openid", "audience:server:client_id:surya-agentgw"] }),
    "openid groups audience:server:client_id:surya-agentgw",
  );
});

test("quick-start groups are shown as SURYA claims; native claims win", () => {
  const c = displayClaims({ sub: "op", groups: ["surya:tenant:t1", "surya:env:e1", "surya:env-kind:dev", "surya:role:operator", "team-x"] });
  assert.deepEqual([c.surya_tenant, c.surya_env, c.surya_env_kind, c.surya_roles], ["t1", "e1", "dev", ["operator"]]);
  const native = { sub: "a", surya_tenant: "t", groups: ["surya:tenant:other"] };
  assert.equal(displayClaims(native), native);
  assert.equal(displayClaims({ sub: "b" }).surya_roles, undefined);
});

test("the user is labelled by email when the token has one", () => {
  assert.equal(userLabel({ sub: "CghvcGVyYXRvchIFbG9jYWw", email: "operator@quickstart.localhost" }), "operator@quickstart.localhost");
  assert.equal(userLabel({ sub: "alice" }), "alice");
  assert.equal(userLabel({}), "?");
});

test("SSE parser handles split chunks, ids, multi-line data and comments", () => {
  const p = new SSEParser();
  assert.deepEqual(p.push("event: run\ndata: {\"a\""), []);
  assert.deepEqual(p.push(":1}\n\n: keepalive\n\nid: 7\r\nevent: trace\r\ndata: x\r\ndata: y\r\n\r\n"), [
    { event: "run", id: "", data: '{"a":1}' },
    { event: "trace", id: "7", data: "x\ny" },
  ]);
});

const run = (over: Partial<Run>): Run => ({
  id: "r",
  agent: "triage",
  requested_by: "alice",
  state: "TASK_STATE_WORKING",
  step: "plan",
  plan: ["ops/read", "ops/restart"],
  proposed: [],
  sentinel_score: 0,
  detail: "",
  started_at: "",
  updated_at: "",
  ...over,
});

const trace = (seq: number, over: Partial<Trace>): Trace => ({
  seq,
  trace_id: "t",
  span_id: "s",
  kind: "tool",
  reasoning_summary: "",
  considered_options: [],
  selected_action: "",
  confidence: 0,
  policy_checks: [],
  input_trust: "TRUST_LEVEL_AUTHENTICATED_USER",
  occurred_at: "",
  ...over,
});

test("plan layout marks done, current, blocked and final states", () => {
  const l = layoutPlan(run({}), [trace(1, { selected_action: "ops/read" })]);
  assert.deepEqual(
    l.nodes.map((n) => n.status),
    ["done", "done", "current", "pending"],
  );
  assert.equal(l.edges.length, 3);
  const paused = layoutPlan(run({}), [trace(1, { selected_action: "ops/restart", policy_checks: [{ name: "hitl", passed: false }] })]);
  assert.equal(paused.nodes[2].status, "blocked");
  const done = layoutPlan(run({ state: "TASK_STATE_COMPLETED", finished_at: "x", proposed: ["ops/restart"] }), [trace(1, { selected_action: "ops/read" })]);
  assert.deepEqual(
    done.nodes.map((n) => n.status),
    ["done", "done", "blocked", "done"],
  );
  assert.ok(done.nodes[2].write);
  const failed = layoutPlan(run({ state: "TASK_STATE_FAILED", finished_at: "x" }), []);
  assert.deepEqual(
    failed.nodes.map((n) => n.status),
    ["done", "failed", "failed", "failed"],
  );
  const long = layoutPlan(run({ plan: ["a", "b", "c", "d", "e", "f"] }), []);
  assert.ok(long.nodes[4].y > 0 && long.nodes[4].x === long.nodes[3].x, "rows snake");
});

test("a client run that the kill switch ended shows as halted and failed", () => {
  const halted = layoutPlan(run({ kind: "client", plan: [], state: "TASK_STATE_HALTED", finished_at: "x" }), []);
  assert.deepEqual(
    halted.nodes.map((n) => [n.label, n.status]),
    [
      ["triage", "done"],
      ["halted", "failed"],
    ],
  );
});

test("a write that a human approved and that ran is done, not blocked", () => {
  const pause = trace(2, { selected_action: "ops/restart", policy_checks: [{ name: "hitl", passed: false }, { name: "gateway", passed: true }] });
  const ran = trace(3, { selected_action: "ops/restart", policy_checks: [{ name: "hitl", passed: true }, { name: "gateway", passed: true }] });
  const refused = trace(3, { selected_action: "ops/restart", policy_checks: [{ name: "hitl", passed: true }, { name: "gateway", passed: false }] });
  const status = (over: Partial<Run>, traces: Trace[]) => layoutPlan(run(over), [trace(1, { selected_action: "ops/read" }), ...traces]).nodes.map((n) => n.status);
  assert.deepEqual(status({ state: "TASK_STATE_COMPLETED", finished_at: "x" }, [pause, ran]), ["done", "done", "done", "done"]);
  assert.deepEqual(status({ state: "TASK_STATE_REJECTED", finished_at: "x" }, [pause]), ["done", "done", "blocked", "failed"], "never ran");
  assert.deepEqual(status({ state: "TASK_STATE_FAILED", finished_at: "x" }, [pause, refused]), ["done", "done", "failed", "failed"], "approved, then refused");
  const twice = { plan: ["ops/restart", "ops/restart"] };
  assert.deepEqual(
    layoutPlan(run(twice), [pause, ran, pause]).nodes.map((n) => n.status),
    ["done", "done", "blocked", "pending"],
    "each call has its own outcome",
  );
});

test("Dex subjects are shown as their user id; every other subject is unchanged", () => {
  assert.equal(subjectLabel("CghvcGVyYXRvchIFbG9jYWw"), "operator");
  const dex = (user: string, conn: string) => {
    const [u, c] = [Buffer.from(user), Buffer.from(conn)];
    return Buffer.concat([Buffer.from([0x0a, u.length]), u, Buffer.from([0x12, c.length]), c]).toString("base64url");
  };
  assert.equal(subjectLabel(dex("operator", "ldap")), "operator (ldap)", "another connector is named");
  for (const s of ["alice", "agent:triage", "", "Cg", "CghvcGVyYXRvcg", "CghvcGVyYXRvchIFbG9jYWwx", dex("a\u202eb", "local"), dex("a\nb", "local"), dex("a", "")]) {
    assert.equal(subjectLabel(s), s);
  }
});

test("deviations flag guard verdicts, failed checks and low-confidence external plans", () => {
  const a = deviations([
    trace(1, { kind: "guard", selected_action: "allow" }),
    trace(2, { kind: "guard", selected_action: "quarantine", reasoning_summary: "guard" }),
    trace(3, { kind: "tool", selected_action: "x", policy_checks: [{ name: "gateway", passed: false }] }),
    trace(4, { kind: "tool", selected_action: "y", policy_checks: [{ name: "hitl", passed: false }] }),
    trace(5, { kind: "plan", confidence: 0.2, input_trust: "TRUST_LEVEL_EXTERNAL" }),
  ]);
  assert.deepEqual(
    a.map((x) => [x.seq, x.level]),
    [
      [2, "critical"],
      [3, "critical"],
      [5, "warn"],
    ],
  );
});

test("draft helpers edit only risk keys and collect the pack with CODEOWNERS", () => {
  const y = "name: ops/restart\naccess_mode: read\ndestructive: false\ninput_schema:\n  access_mode: nested\n";
  const w = setTopLevel(y, "access_mode", "write");
  assert.equal(getTopLevel(w, "access_mode"), "write");
  assert.ok(w.includes("  access_mode: nested"));
  assert.equal(getTopLevel(setTopLevel(y, "requires_hitl", "true"), "requires_hitl"), "true");
  const picked = { "p/tools/a.yaml": y, "p/pack.yaml": "x", "p/.hidden/z.yaml": "h", "other/b.yaml": "o", ".github/CODEOWNERS": "* @o", "p/run.sh": "s" };
  const d = collect(picked, "p");
  assert.deepEqual(Object.keys(d).sort(), ["CODEOWNERS", "pack.yaml", "tools/a.yaml"]);
  assert.equal(findManifest(d, "ops/restart"), "tools/a.yaml");
  assert.deepEqual(changed(d, { ...d, "tools/a.yaml": w }), ["tools/a.yaml"]);
});

test("routes", () => {
  assert.deepEqual(route("/console/"), { name: "mission" });
  assert.deepEqual(route("/console/runs/a%2Fb"), { name: "run", id: "a/b" });
  assert.deepEqual(route("/console/inbox/"), { name: "inbox" });
  assert.deepEqual(route("/console/agents"), { name: "agents" });
  assert.deepEqual(route("/console/nope"), { name: "missing" });
});

test("each pack has its own current release", () => {
  const r = (pack: string, digest: string, current: boolean) => ({ pack, digest, current }) as Release;
  const got = currentDigests([r("payments", "d3", true), r("triage", "d2", false), r("triage", "d1", true)]);
  assert.deepEqual([...got].sort(), ["d1", "d3"]);
});
