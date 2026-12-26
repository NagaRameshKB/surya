// Headless Chromium walk through the console against the server at argv[2]. Exits non-zero
// on the first failed expectation. Screenshots go to build/web-e2e/.
import { createRequire } from "node:module";
import { mkdirSync, writeFileSync } from "node:fs";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright-core");
const base = process.argv[2];
const shots = new URL("../../build/web-e2e/", import.meta.url).pathname;
mkdirSync(shots, { recursive: true });

const problems = [];
const browser = await chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {});
const page = await (await browser.newContext({ viewport: { width: 1400, height: 900 } })).newPage();
page.on("console", (m) => {
  if (m.type() === "error" && !/status of 40[34]/.test(m.text())) problems.push("console: " + m.text());
});
page.on("pageerror", (e) => problems.push("pageerror: " + e.message));

const step = (name) => console.log("✓ " + name);
const expect = (cond, what) => {
  if (!cond) throw new Error("expectation failed: " + what);
};
const shot = (name) => page.screenshot({ path: shots + name + ".png", fullPage: true });

try {
  await page.goto(base + "/console/");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForURL(base + "/console/");
  await page.getByTestId("who").waitFor();
  expect((await page.getByTestId("who").innerText()).includes("bob"), "signed in as bob");
  step("OIDC code flow with PKCE");

  await page.getByTestId("runs").getByText("run-42").waitFor();
  await page.getByTestId("tile-pending-approvals").getByText("1").waitFor();
  expect((await page.getByTestId("killswitch").innerText()).includes("Platform running"), "kill switch state");
  await shot("mission-control");
  step("Mission Control: metrics, runs, kill switch");

  await page.getByTestId("runs").getByText("run-42").click();
  await page.waitForURL(/\/console\/runs\/run-42$/);
  await page.getByTestId("inspector").waitFor();
  expect((await page.locator("[data-testid=node-done]").count()) >= 2, "done nodes in plan");
  expect((await page.locator("[data-testid=node-blocked]").count()) === 1, "proposed write blocked");
  await page.getByTestId("alerts").getByText("quarantine").waitFor();
  await page.getByTestId("timeline").getByText("demo-ops/read_metrics -> demo-ops/restart_service").click();
  const summary = await page.getByTestId("inspector").innerText();
  expect(summary.includes("metrics first") && !summary.includes("alice@example.com"), "redacted reasoning in inspector");
  await page.getByTestId("timeline").getByText('<img src=x onerror="window.__xss=2">').click();
  expect((await page.getByTestId("inspector").innerText()).includes("<script>window.__xss=1</script>"), "markup shown as text");
  expect((await page.evaluate(() => window.__xss)) === undefined, "stored XSS executed");
  await page.getByTestId("timeline").getByText("demo-ops/read_metrics -> demo-ops/restart_service").click();
  await shot("run-detail");
  step("Run view: plan DAG, deviation alert, CoT trace inspector (live stream), XSS payloads inert");

  await page.getByRole("link", { name: "Approvals" }).click();
  await page.getByTestId("diff").waitFor();
  const diff = await page.getByTestId("diff").innerText();
  // A reviewer sees exactly what they approve, the values PII redaction would hide included.
  expect(diff.includes("checkout") && diff.includes("oncall@example.com"), "exact proposed change for the reviewer");
  expect((await page.getByTestId("args-redacted").count()) === 0, "reviewer shown a redacted preview");
  expect(diff.includes("<img src=x") && (await page.evaluate(() => window.__xss)) === undefined, "argument markup inert");
  await page.getByLabel("Decision reason").fill("change ticket 42");
  await shot("approval-inbox");
  await page.getByRole("button", { name: "Approve" }).click();
  await page.getByTestId("decision").getByText("approved").waitFor();
  step("HITL inbox: context, proposed change, approve");

  await page.getByRole("link", { name: "Agents" }).click();
  const agents = page.getByTestId("agents");
  await agents.getByText("refund-assistant").waitFor();
  const list = await agents.innerText();
  for (const want of ["registered", "external", "payments", "pay@example.com", "Proposes refunds", "pay/refund", "calculate_tax", "not controlled", "$200.00 a month"]) {
    expect(list.includes(want), "agent record shows " + want + ": " + list);
  }
  await page.getByLabel("Stop reason for refund-assistant").fill("wrong refunds");
  const control = page.getByTestId("switch-refund-assistant");
  await control.getByRole("button", { name: "Stop" }).click();
  await control.getByText("Someone else must resume it").waitFor();
  await page.getByLabel("Resume reason for refund-assistant").fill("fixed");
  await control.getByRole("button", { name: "Resume" }).click();
  await control.getByText("not permitted").waitFor(); // the person who stopped it cannot resume it
  step("Agents: stop one agent, resuming needs a second person");
  const strangers = page.getByTestId("unregistered");
  await strangers.getByText("nightly-bot").first().waitFor();
  await strangers.getByText("Show").click();
  const seen = await strangers.innerText();
  expect(seen.includes("- tool: demo-ops/read_metrics") && seen.includes("<img src=x"), "unregistered login with its draft: " + seen);
  expect((await page.evaluate(() => window.__xss)) === undefined, "agent name markup inert");
  await shot("agents");
  step("Agents: registration record with owner, purpose, tools and budget");

  await page.getByRole("button", { name: "Fill in a record" }).click();
  const form = page.getByTestId("register-form");
  await form.getByText("Purpose: 10 to 500 characters.").waitFor();
  expect((await form.getByRole("link").count()) === 0, "no link before the record is complete");
  for (const [label, value] of Object.entries({
    Name: "price-watch", Purpose: 'Watches prices: "ours" & theirs # daily', Team: "pricing", Contact: "pricing@example.com", Operators: "u-7, u-8",
    Version: "v2.0.1", "Code review": "https://github.com/acme/prices/pull/4", "Tools it runs itself": "parse_html", Repository: "acme/agents", "Pack folder": "packs/pricing",
  })) {
    await form.getByLabel(label, { exact: true }).fill(value);
  }
  await form.getByLabel("Use demo-ops/read_metrics").selectOption("on");
  await form.getByLabel("Use demo-ops/restart_service").selectOption("ask");
  const create = new URL(await form.getByRole("link", { name: "Create the file on GitHub" }).getAttribute("href"));
  expect(create.origin + create.pathname === "https://github.com/acme/agents/new/main/packs/pricing/agents", "link: " + create);
  expect(create.searchParams.get("value") === (await form.getByTestId("register-yaml").textContent()), "the link carries the record shown");
  writeFileSync(shots + "record.yaml", create.searchParams.get("value"));
  await shot("register-agent");
  step("Agents: fill in a record and hand it to GitHub");

  await page.getByRole("link", { name: "Governance Studio" }).click();
  await page.getByTestId("registry-tools").getByText("demo-ops/restart_service").waitFor();
  const locked = await page.getByTestId("registry-tools").getByRole("switch").evaluateAll((els) => els.every((e) => e.disabled));
  expect(locked, "registry risk toggles are read-only");
  await page.getByTestId("environments").getByText("dev").first().waitFor();
  await page.getByRole("button", { name: "Edit dev" }).click();
  const env = page.getByTestId("edit-dev");
  await env.getByLabel("Most for one run").fill("3");
  await env.getByLabel("Only registered agents").check();
  await env.getByText("Going back takes two tenant admins").waitFor();
  await env.getByLabel("Only registered agents").uncheck();
  await shot("governance-studio");
  await env.getByRole("button", { name: "Save" }).click();
  await page.getByTestId("environments").getByText("$3.00").waitFor();
  step("Governance Studio: signed registry read-only, environments");

  await page.getByRole("link", { name: "Releases" }).click();
  await page.getByTestId("promotion-path").getByText("dev").first().waitFor();
  // This gateway has no release section: the page says so instead of showing failed requests.
  await page.getByTestId("releases-off").waitFor();
  expect((await page.getByRole("alert").count()) === 0, "no error boxes on the release page");
  await shot("release-manager");
  step("Release Manager");

  // The same page with a release section, answered from here: what a security reviewer sees.
  const digest = "sha256:" + "a".repeat(64);
  const promotion = {
    id: "p1", environment_id: "e", source_environment_id: "s", digest, requested_by: "rm", status: "pending",
    approvals: 1, approvals_required: 1, expires_at: "2027-01-01T00:00:00Z", review_agents: ["refund-assistant"],
  };
  const answers = {
    "/console/config.json": async (route) => route.fulfill({ json: { ...(await (await route.fetch()).json()), releases: true } }),
    "/v1/releases": (route) => route.fulfill({ json: { releases: [] } }),
    "/v1/github/bindings": (route) => route.fulfill({ json: { bindings: [] } }),
    "/v1/releases/promotions": (route) => route.fulfill({ json: { promotions: [promotion] } }),
    "/v1/releases/promotions/p1/review": (route) => {
      if (route.request().method() === "POST") {
        promotion.reviewed_by = "bob";
        return route.fulfill({ json: promotion });
      }
      return route.fulfill({
        json: {
          promotion,
          evaluation: { passed: true, cases_passed: 2, cases_total: 2, redteam_caught: 6, redteam_total: 6, finished_at: "2026-12-24T10:00:00Z" },
          agents: [{
            agent: "refund-assistant", needed: true, why: "changed", prompt: `<img src=x onerror="window.__xss=1">`,
            changes: [{ what: "limits.max_tool_calls", before: "100", after: "200", needs_review: true }],
            record: {
              runtime: "external", purpose: "Proposes refunds.", local_tools: ["calculate_tax"],
              owner: { team: "payments", contact: "pay@example.com", operators: ["u-1"] },
              artifact: { version: "v2", review_url: "https://github.com/acme/refunds/pull/89" },
            },
            tools: [{ name: "pay/refund", description: "", access_mode: "write", destructive: true, requires_hitl: true, hosts: ["https://pay.internal"], shared: false }],
            last_review: { reviewer: "sec", reviewed_at: "2026-11-01T10:00:00Z" },
          }],
        },
      });
    },
    "/v1/releases/promotions/p1/reject": (route) => {
      Object.assign(promotion, { status: "rejected", rejected_by: "bob", reason: route.request().postDataJSON().reason });
      return route.fulfill({ json: promotion });
    },
  };
  for (const [path, answer] of Object.entries(answers)) await page.route(base + path, answer);
  await page.goto(base + "/console/releases");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByTestId("who").waitFor();
  await page.getByRole("link", { name: "Releases" }).click();
  await page.getByRole("button", { name: "Look at it" }).click();
  const review = page.getByTestId("security-review");
  await review.getByText("Proposes refunds. Owner").waitFor();
  await review.getByText("System prompt").click();
  const shown = await review.innerText();
  for (const want of ["changed since the last review", "limits.max_tool_calls", "200", "https://pay.internal", "destructive", "calculate_tax", "Not controlled", "6 of 6 attacks", "<img src=x"]) {
    expect(shown.includes(want), "review shows " + want + ": " + shown);
  }
  expect((await page.evaluate(() => window.__xss)) === undefined, "prompt markup inert");
  await shot("security-review");
  await review.getByRole("button", { name: "Approve the security review" }).click();
  await page.getByText("security review done").waitFor();
  await page.getByLabel("Reason for the rejection").fill("Too many calls.");
  await review.getByRole("button", { name: "Reject" }).click();
  await page.getByTestId("promotions").getByText("Too many calls.").waitFor();
  step("Security review of a production release: approve and reject");

  // The yearly renewal, on the agent list: the agent as this gateway knows it, in a prod it is not.
  const review2 = { state: "expired", reviewer: "sec", reviewed_at: "2025-11-01T10:00:00Z", expires_at: "2026-11-01T10:00:00Z" };
  await page.route(base + "/v1/registry/agents", async (route) => {
    const got = await (await route.fetch()).json();
    got.agents.forEach((a) => (a.review = review2));
    return route.fulfill({ json: got });
  });
  await page.route(base + "/v1/agents/refund-assistant/review", (route) => {
    if (route.request().method() === "POST") {
      expect(route.request().postDataJSON().digest === digest, "the renewal names what was looked at");
      review2.state = "ok";
      return route.fulfill({ json: {} });
    }
    return route.fulfill({
      json: { agent: "refund-assistant", digest, needed: true, why: "expired", prompt: "", changes: [], tools: [], record: { runtime: "external", purpose: "Proposes refunds." } },
    });
  });
  await page.getByRole("link", { name: "Agents" }).click();
  const listed = page.getByTestId("agents");
  await listed.getByText("review expired").waitFor();
  await listed.getByRole("button", { name: "Review it" }).click();
  await listed.getByText("The last review is more than a year old.").waitFor();
  await shot("review-renewal");
  await listed.getByRole("button", { name: "Renew the security review" }).click();
  await listed.getByText("security review", { exact: true }).waitFor();
  step("Agents: renew an expired security review");

  // A tenant admin lowers the agent's month; more than was reviewed is not offered. The budget API
  // comes with the release section, so it is answered from here.
  const budget = { reviewed_limit_micro_usd: 200e6, limit_micro_usd: 200e6, spent_micro_usd: 12e6, reserved_micro_usd: 0 };
  await page.route(base + "/v1/agents/refund-assistant/budget", (route) => {
    if (route.request().method() === "PUT") Object.assign(budget, route.request().postDataJSON(), { set_by: "bob" });
    return route.fulfill({ json: budget });
  });
  await listed.getByRole("button", { name: "This month" }).click();
  const month = page.getByLabel("Month limit for refund-assistant");
  await month.fill("201");
  expect(await listed.getByRole("button", { name: "Set limit" }).isDisabled(), "more than the reviewed budget");
  await month.fill("50");
  await listed.getByRole("button", { name: "Set limit" }).click();
  await page.getByTestId("budget-refund-assistant").getByText("Lowered by").waitFor();
  expect(budget.limit_micro_usd === 50e6, "limit sent: " + JSON.stringify(budget));
  step("Agents: lower a month budget");

  const stored = await page.evaluate(() => ({ local: localStorage.length, session: Object.keys(sessionStorage), cookie: document.cookie }));
  expect(stored.local === 0 && stored.session.length === 0 && stored.cookie === "", "no token persisted: " + JSON.stringify(stored));
  step("token held in memory only");
  const csp = problems.filter((p) => p.includes("Content Security Policy"));
  expect(csp.length === 0, "no CSP violations: " + csp.join("; "));
  expect(problems.length === 0, "no page errors: " + problems.join("; "));
  step("no CSP violations or page errors");
} catch (e) {
  await shot("failure").catch(() => {});
  console.error(String(e.stack ?? e));
  console.error(problems.join("\n"));
  process.exitCode = 1;
} finally {
  await browser.close();
}
