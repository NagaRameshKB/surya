import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { completeLogin, getClaims, getToken, login, logout } from "./auth.ts";
import { navigate, replace, route, usePath } from "./router.ts";
import { Inbox } from "./views/Inbox.tsx";
import { MissionControl } from "./views/MissionControl.tsx";
import { Releases } from "./views/Releases.tsx";
import { RunDetail } from "./views/RunDetail.tsx";
import { Studio } from "./views/Studio.tsx";
import "./styles.css";

const tabs: { path: string; label: string }[] = [
  { path: "/console/", label: "Mission Control" },
  { path: "/console/inbox", label: "Approvals" },
  { path: "/console/studio", label: "Governance Studio" },
  { path: "/console/releases", label: "Releases" },
];

let finishing: Promise<string> | undefined; // one code exchange even if effects run twice

function App() {
  const path = usePath();
  const r = route(path);
  const [, force] = useState(0);
  const [err, setErr] = useState("");
  useEffect(() => {
    if (r.name !== "callback") return;
    finishing ??= completeLogin(new URLSearchParams(location.search));
    finishing.then(
      (back) => replace(back),
      (e: Error) => setErr(e.message),
    );
  }, [r.name]);
  if (r.name === "callback") return <div className="center">{err ? <SignIn error={err} /> : "Signing in…"}</div>;
  if (!getToken()) return <SignIn />;
  const c = getClaims();
  return (
    <div className="app">
      <nav>
        <span className="brand">SURYA</span>
        {tabs.map((t) => (
          <a
            key={t.path}
            href={t.path}
            className={(t.path === "/console/" ? r.name === "mission" || r.name === "run" : path.startsWith(t.path)) ? "active" : ""}
            onClick={(e) => {
              e.preventDefault();
              navigate(t.path);
            }}
          >
            {t.label}
          </a>
        ))}
        <span className="who" data-testid="who">
          {c.sub} · env {c.surya_env_kind ?? "?"} · {(c.surya_roles ?? []).join(", ")}
          {c.acr ? " · acr " + c.acr : ""}
        </span>
        <button
          onClick={() => {
            logout();
            force((n) => n + 1);
          }}
        >
          Sign out
        </button>
      </nav>
      <main>
        {r.name === "mission" ? <MissionControl /> : null}
        {r.name === "run" ? <RunDetail id={r.id!} /> : null}
        {r.name === "inbox" ? <Inbox /> : null}
        {r.name === "studio" ? <Studio /> : null}
        {r.name === "releases" ? <Releases /> : null}
        {r.name === "missing" ? <p className="empty">Not found.</p> : null}
      </main>
    </div>
  );
}

function SignIn({ error }: { error?: string }) {
  const [busy, setBusy] = useState(false);
  return (
    <div className="center signin">
      <h1>SURYA console</h1>
      {error ? <div className="error">{error}</div> : null}
      <button
        className="primary"
        disabled={busy}
        onClick={() => {
          setBusy(true);
          login().catch(() => setBusy(false));
        }}
      >
        Sign in
      </button>
      <p className="hint">Single sign-on with your organization's identity provider.</p>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
