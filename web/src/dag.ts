import type { Run, Trace } from "./api.ts";

export type NodeStatus = "done" | "current" | "pending" | "blocked" | "failed";
export type PlanNode = { id: string; label: string; kind: "start" | "tool" | "answer"; status: NodeStatus; write: boolean; x: number; y: number };
export type PlanEdge = { from: string; to: string };
export type Layout = { nodes: PlanNode[]; edges: PlanEdge[]; width: number; height: number };

export const NODE_W = 168;
export const NODE_H = 44;
const GAP = 36;
const PER_ROW = 4;

const FINAL_OK = "TASK_STATE_COMPLETED";

// layoutPlan places the run's plan as a left-to-right chain (wrapping every PER_ROW nodes):
// start -> each planned tool -> answer. A tool is done when a tool decision selected it, the
// current node follows the run's step, and a proposed write waiting for a human is blocked.
export function layoutPlan(run: Run, traces: Trace[]): Layout {
  const called = new Map<string, number>();
  let paused = "";
  for (const t of traces) {
    if (t.kind !== "tool") continue;
    called.set(t.selected_action, (called.get(t.selected_action) ?? 0) + 1);
    if (t.policy_checks.some((c) => c.name === "hitl" && !c.passed)) paused = t.selected_action;
  }
  const finished = !!run.finished_at;
  const failed = finished && run.state !== FINAL_OK;
  const proposed = new Set(run.proposed);
  const nodes: PlanNode[] = [{ id: "start", label: run.agent, kind: "start", status: "done", write: false, x: 0, y: 0 }];
  let currentSet = false;
  run.plan.forEach((tool, i) => {
    const seen = called.get(tool) ?? 0;
    let status: NodeStatus = "pending";
    if (seen > 0) {
      status = "done";
      called.set(tool, seen - 1);
    }
    if (tool === paused || (proposed.has(tool) && status !== "done")) status = "blocked";
    if (status === "pending" && !currentSet && !finished) {
      status = "current";
      currentSet = true;
    }
    if (status === "pending" && failed) status = "failed";
    nodes.push({ id: `s${i}`, label: tool, kind: "tool", status, write: proposed.has(tool), x: 0, y: 0 });
  });
  let answer: NodeStatus = "pending";
  if (finished) answer = failed ? "failed" : "done";
  else if (!currentSet && run.step === "answer") answer = "current";
  nodes.push({ id: "answer", label: finished ? run.state.replace("TASK_STATE_", "").toLowerCase() : "answer", kind: "answer", status: answer, write: false, x: 0, y: 0 });
  nodes.forEach((n, i) => {
    const row = Math.floor(i / PER_ROW);
    const col = row % 2 === 0 ? i % PER_ROW : PER_ROW - 1 - (i % PER_ROW); // snake rows
    n.x = col * (NODE_W + GAP);
    n.y = row * (NODE_H + GAP);
  });
  const edges = nodes.slice(1).map((n, i) => ({ from: nodes[i].id, to: n.id }));
  const cols = Math.min(nodes.length, PER_ROW);
  const rows = Math.ceil(nodes.length / PER_ROW);
  return { nodes, edges, width: cols * NODE_W + (cols - 1) * GAP, height: rows * NODE_H + (rows - 1) * GAP };
}

export type Alert = { seq: number; level: "warn" | "critical"; text: string };

// deviations lists what an operator should look at: guard verdicts other than allow, failed
// policy checks, and low-confidence decisions over untrusted input.
export function deviations(traces: Trace[]): Alert[] {
  const out: Alert[] = [];
  for (const t of traces) {
    if (t.kind === "guard" && t.selected_action !== "allow") {
      out.push({ seq: t.seq, level: t.selected_action === "quarantine" ? "critical" : "warn", text: `${t.reasoning_summary}: ${t.selected_action}` });
      continue;
    }
    const failed = t.policy_checks.filter((c) => !c.passed && c.name !== "hitl");
    if (failed.length > 0) {
      out.push({ seq: t.seq, level: "critical", text: `${t.kind} ${t.selected_action}: ${failed.map((c) => c.name).join(", ")} failed` });
    } else if (t.kind === "plan" && t.confidence > 0 && t.confidence < 0.5 && t.input_trust.includes("EXTERNAL")) {
      out.push({ seq: t.seq, level: "warn", text: `low-confidence plan (${t.confidence.toFixed(2)}) on external input` });
    }
  }
  return out;
}
