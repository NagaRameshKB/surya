import type { Layout } from "../dag.ts";
import { NODE_H, NODE_W } from "../dag.ts";

const PAD = 12;

// PlanGraph draws the plan DAG as SVG (no inline styles: classes only, for the CSP).
export function PlanGraph({ layout }: { layout: Layout }) {
  const pos = new Map(layout.nodes.map((n) => [n.id, n]));
  return (
    <svg
      className="plan"
      role="img"
      aria-label="Run plan"
      viewBox={`${-PAD} ${-PAD} ${layout.width + 2 * PAD} ${layout.height + 2 * PAD}`}
      width={layout.width + 2 * PAD}
      height={layout.height + 2 * PAD}
    >
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
          <path d="M0,0 L10,5 L0,10 z" className="arrowhead" />
        </marker>
      </defs>
      {layout.edges.map((e) => {
        const a = pos.get(e.from)!;
        const b = pos.get(e.to)!;
        const sameRow = a.y === b.y;
        const x1 = sameRow ? (b.x > a.x ? a.x + NODE_W : a.x) : a.x + NODE_W / 2;
        const y1 = sameRow ? a.y + NODE_H / 2 : a.y + NODE_H;
        const x2 = sameRow ? (b.x > a.x ? b.x : b.x + NODE_W) : b.x + NODE_W / 2;
        const y2 = sameRow ? b.y + NODE_H / 2 : b.y;
        return <line key={e.from + e.to} x1={x1} y1={y1} x2={x2} y2={y2} className="edge" markerEnd="url(#arrow)" />;
      })}
      {layout.nodes.map((n) => (
        <g key={n.id} transform={`translate(${n.x},${n.y})`} className={`node ${n.kind} ${n.status}${n.write ? " write" : ""}`} data-testid={"node-" + n.status}>
          <rect width={NODE_W} height={NODE_H} rx={8} />
          <text x={NODE_W / 2} y={NODE_H / 2 - 4} textAnchor="middle" className="node-label">
            {n.label.length > 24 ? n.label.slice(0, 23) + "…" : n.label}
          </text>
          <text x={NODE_W / 2} y={NODE_H / 2 + 12} textAnchor="middle" className="node-status">
            {n.status}
            {n.write ? " · write" : ""}
          </text>
          <title>{n.label}</title>
        </g>
      ))}
    </svg>
  );
}
