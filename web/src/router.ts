import { useEffect, useState } from "react";

const listeners = new Set<() => void>();

export function navigate(path: string): void {
  if (path === location.pathname) return;
  history.pushState(null, "", path);
  listeners.forEach((l) => l());
}

// replace swaps the current entry (used after sign-in so the code never stays in history).
export function replace(path: string): void {
  history.replaceState(null, "", path);
  listeners.forEach((l) => l());
}

export function usePath(): string {
  const [p, setP] = useState(location.pathname);
  useEffect(() => {
    const on = () => setP(location.pathname);
    listeners.add(on);
    window.addEventListener("popstate", on);
    return () => {
      listeners.delete(on);
      window.removeEventListener("popstate", on);
    };
  }, []);
  return p;
}

export type Route = { name: "mission" | "run" | "inbox" | "agents" | "studio" | "releases" | "callback" | "missing"; id?: string };

export function route(path: string): Route {
  const p = path.replace(/^\/console/, "").replace(/\/+$/, "") || "/";
  if (p === "/") return { name: "mission" };
  if (p === "/callback") return { name: "callback" };
  if (p === "/inbox") return { name: "inbox" };
  if (p === "/agents") return { name: "agents" };
  if (p === "/studio") return { name: "studio" };
  if (p === "/releases") return { name: "releases" };
  const m = /^\/runs\/([^/]+)$/.exec(p);
  if (m) return { name: "run", id: decodeURIComponent(m[1]) };
  return { name: "missing" };
}
