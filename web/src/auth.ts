// OIDC authorization code flow with PKCE for a public client (no client secret).
// The access token lives only in this module's memory: never in localStorage, cookies or the
// URL. The PKCE verifier and state survive the redirect in sessionStorage and are removed on use.

export type Claims = {
  sub?: string;
  email?: string;
  exp?: number;
  surya_tenant?: string;
  surya_env?: string;
  surya_env_kind?: string;
  surya_roles?: string[];
  acr?: string;
  groups?: string[];
};

type Discovery = { issuer: string; authorization_endpoint: string; token_endpoint: string };
export type Config = { issuer: string; client_id: string; scopes?: string[]; development?: boolean; releases?: boolean };

let token = "";
let claims: Claims = {};

const PENDING = "surya.console.pkce";

export function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function randomString(n = 32): string {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b64url(b);
}

export async function challenge(verifier: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return b64url(new Uint8Array(d));
}

// decodeClaims reads a JWT payload for display only; the server verifies every token.
export function decodeClaims(jwt: string): Claims {
  const part = jwt.split(".")[1];
  if (!part) return {};
  try {
    const pad = part.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((part.length + 3) % 4);
    return JSON.parse(atob(pad)) as Claims;
  } catch {
    return {};
  }
}

// scopeParam is the sign-in scope: openid plus the configured extras (the quick start's Dex
// needs groups and the gateway audience), without duplicates.
export function scopeParam(cfg: Config): string {
  return [...new Set(["openid", ...(cfg.scopes ?? [])])].join(" ");
}

// displayClaims fills the SURYA claims from "surya:" groups when the token carries only groups
// (the quick start's Dex). Display only: the gateway maps and verifies them itself.
export function displayClaims(c: Claims): Claims {
  if (c.surya_tenant || !c.groups) return c;
  const out: Claims = { ...c, surya_roles: [] };
  for (const g of c.groups) {
    const [prefix, kind, ...rest] = g.split(":");
    const v = rest.join(":");
    if (prefix !== "surya" || !v) continue;
    if (kind === "tenant") out.surya_tenant = v;
    else if (kind === "env") out.surya_env = v;
    else if (kind === "env-kind") out.surya_env_kind = v;
    else if (kind === "role") out.surya_roles!.push(v);
  }
  return out;
}

// userLabel names the signed-in user: the email when the token has one (Dex's subject is an
// opaque encoding), else the subject.
export function userLabel(c: Claims): string {
  return c.email || c.sub || "?";
}

// whoResumes says who may let a stopped agent work again.
export function whoResumes(stop: { automatic?: boolean }): string {
  return stop.automatic ? "Stopped automatically: a security reviewer must resume it." : "Someone else must resume it.";
}

// subjectLabel makes a recorded subject readable. Dex encodes its user and connector ids into
// the subject (base64url protobuf: field 1 user id, field 2 connector id); this shows the user
// id, with the connector unless it is Dex's own password store. Any other subject is returned
// unchanged. Display only: policy and audit always compare the full subject.
export function subjectLabel(sub: string): string {
  if (!/^Cg[\w-]+$/.test(sub)) return sub;
  try {
    const raw = Uint8Array.from(atob(sub.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
    const n = raw[1];
    const m = raw[n + 3];
    if (raw[0] !== 0x0a || raw[n + 2] !== 0x12 || n === 0 || n > 127 || m === 0 || m > 127 || raw.length !== n + m + 4) return sub;
    const text = new TextDecoder("utf-8", { fatal: true });
    const user = text.decode(raw.slice(2, n + 2));
    const connector = text.decode(raw.slice(n + 4));
    if (/[^\p{L}\p{N}\p{P}\p{S} ]/u.test(user + connector)) return sub;
    return connector === "local" ? user : `${user} (${connector})`;
  } catch {
    return sub;
  }
}

let uiConfigOnce: Promise<Config> | undefined;

// uiConfig is the gateway's /console/config.json, fetched once.
export function uiConfig(): Promise<Config> {
  uiConfigOnce ??= fetch("/console/config.json").then((r) => r.json() as Promise<Config>);
  return uiConfigOnce;
}

async function config(): Promise<{ cfg: Config; disc: Discovery }> {
  const cfg = await uiConfig();
  const res = await fetch(cfg.issuer.replace(/\/$/, "") + "/.well-known/openid-configuration");
  const disc = (await res.json()) as Discovery;
  if (disc.issuer !== cfg.issuer) throw new Error("issuer mismatch in discovery");
  return { cfg, disc };
}

export function redirectURI(): string {
  return location.origin + "/console/callback";
}

export async function login(): Promise<void> {
  const { cfg, disc } = await config();
  const verifier = randomString(48);
  const state = randomString(16);
  sessionStorage.setItem(PENDING, JSON.stringify({ verifier, state, back: location.pathname }));
  const q = new URLSearchParams({
    response_type: "code",
    client_id: cfg.client_id,
    redirect_uri: redirectURI(),
    scope: scopeParam(cfg),
    state,
    code_challenge: await challenge(verifier),
    code_challenge_method: "S256",
  });
  location.assign(disc.authorization_endpoint + "?" + q.toString());
}

// completeLogin finishes the redirect; it returns the path to go back to.
export async function completeLogin(params: URLSearchParams): Promise<string> {
  const raw = sessionStorage.getItem(PENDING);
  sessionStorage.removeItem(PENDING);
  if (!raw) throw new Error("no sign-in in progress");
  const pending = JSON.parse(raw) as { verifier: string; state: string; back: string };
  const { cfg, disc } = await config();
  if (params.get("state") !== pending.state) throw new Error("state mismatch");
  const iss = params.get("iss"); // RFC 9207 mix-up defence
  if (iss !== null && iss !== cfg.issuer) throw new Error("issuer mismatch in response");
  const code = params.get("code");
  if (!code) throw new Error(params.get("error") ?? "no authorization code");
  const res = await fetch(disc.token_endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectURI(),
      client_id: cfg.client_id,
      code_verifier: pending.verifier,
    }),
  });
  if (!res.ok) throw new Error("token exchange failed");
  const body = (await res.json()) as { access_token?: string };
  if (!body.access_token) throw new Error("no access token");
  setToken(body.access_token);
  return pending.back.startsWith("/console/") && pending.back !== "/console/callback" ? pending.back : "/console/";
}

export function setToken(t: string): void {
  token = t;
  claims = decodeClaims(t);
}

export function getToken(): string {
  if (token && claims.exp && claims.exp * 1000 < Date.now()) token = "";
  return token;
}

export function getClaims(): Claims {
  return claims;
}

export function logout(): void {
  token = "";
  claims = {};
}
