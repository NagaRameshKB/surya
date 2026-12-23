import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { completeLogin, displayClaims, getClaims, getToken, login, logout, uiConfig, userLabel } from "./auth.ts";
import { navigate, replace, route, usePath } from "./router.ts";
import { Agents } from "./views/Agents.tsx";
import { Inbox } from "./views/Inbox.tsx";
import { MissionControl } from "./views/MissionControl.tsx";
import { Releases } from "./views/Releases.tsx";
import { RunDetail } from "./views/RunDetail.tsx";
import { Studio } from "./views/Studio.tsx";
import "./styles.css";

const tabs: { path: string; label: string }[] = [
  { path: "/console/", label: "Mission Control" },
  { path: "/console/inbox", label: "Approvals" },
  { path: "/console/agents", label: "Agents" },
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
  const c = displayClaims(getClaims());
  return (
    <div className="app">
      <DevBanner />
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
          {userLabel(c)} · env {c.surya_env_kind ?? "?"} · {(c.surya_roles ?? []).join(", ")}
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
        {r.name === "agents" ? <Agents /> : null}
        {r.name === "studio" ? <Studio /> : null}
        {r.name === "releases" ? <Releases /> : null}
        {r.name === "missing" ? <p className="empty">Not found.</p> : null}
      </main>
    </div>
  );
}

// DevBanner marks every page of a gateway running with -development (the quick start).
function DevBanner() {
  const [dev, setDev] = useState(false);
  useEffect(() => {
    uiConfig().then(
      (c) => setDev(c.development === true),
      () => setDev(false),
    );
  }, []);
  if (!dev) return null;
  return (
    <div className="devbanner" role="alert" data-testid="dev-banner">
      Development mode (quick start): development keys and certificates. Never use this deployment for real work.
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
