import { useCallback, useEffect, useState, type ReactNode } from "react";
import { APIError } from "./api.ts";
import { subjectLabel } from "./auth.ts";

export function Tile(props: { label: string; value: string; hint?: string; tone?: "ok" | "warn" | "bad" }) {
  return (
    <div className={"tile " + (props.tone ?? "")} data-testid={"tile-" + props.label.toLowerCase().replace(/\W+/g, "-")}>
      <div className="tile-label">{props.label}</div>
      <div className="tile-value">{props.value}</div>
      {props.hint ? <div className="tile-hint">{props.hint}</div> : null}
    </div>
  );
}

const stateTone: Record<string, string> = {
  TASK_STATE_COMPLETED: "ok",
  TASK_STATE_WORKING: "info",
  TASK_STATE_FAILED: "bad",
  TASK_STATE_REJECTED: "warn",
  TASK_STATE_CANCELED: "warn",
  TASK_STATE_HALTED: "bad",
};

export function StateBadge({ state }: { state: string }) {
  return <span className={"badge " + (stateTone[state] ?? "")}>{state.replace("TASK_STATE_", "").toLowerCase()}</span>;
}

export function Badge(props: { tone?: string; children: ReactNode; title?: string }) {
  return (
    <span className={"badge " + (props.tone ?? "")} title={props.title}>
      {props.children}
    </span>
  );
}

// KindBadge marks a run that an outside agent registered (OSS-03); orchestrator runs have none.
export function KindBadge({ kind }: { kind?: string }) {
  return kind === "client" ? (
    <Badge tone="info" title="registered by an agent outside SURYA through the SDK or an adapter">
      client
    </Badge>
  ) : null;
}

// Subject shows who a recorded subject is; the full subject stays available on hover.
export function Subject({ sub }: { sub: string }) {
  return <span title={sub}>{subjectLabel(sub)}</span>;
}

export function ErrorBox({ error }: { error: unknown }) {
  if (!error) return null;
  const msg = error instanceof APIError ? `${error.status}: ${error.message}` : String((error as Error).message ?? error);
  return (
    <div className="error" role="alert">
      {msg}
    </div>
  );
}

export function when(ts?: string): string {
  if (!ts) return "—";
  const d = new Date(ts);
  return d.toLocaleString(undefined, { dateStyle: "short", timeStyle: "medium" });
}

export function short(s: string, n = 12): string {
  return s.length > n ? s.slice(0, n) + "…" : s;
}

// useLoad runs load now, every refreshMs (0 = once), and whenever reload() is called.
export function useLoad<T>(load: () => Promise<T>, deps: unknown[], refreshMs = 0) {
  const [data, setData] = useState<T | undefined>(undefined);
  const [error, setError] = useState<unknown>(undefined);
  const [tick, setTick] = useState(0);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  useEffect(() => {
    let live = true;
    const run = () =>
      load().then(
        (d) => {
          if (live) {
            setData(d);
            setError(undefined);
          }
        },
        (e) => live && setError(e),
      );
    run();
    const h = refreshMs > 0 ? setInterval(run, refreshMs) : undefined;
    return () => {
      live = false;
      if (h) clearInterval(h);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  return { data, error, reload };
}

export function Section(props: { title: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <section className="panel">
      <header>
        <h2>{props.title}</h2>
        <div className="actions">{props.actions}</div>
      </header>
      {props.children}
    </section>
  );
}
