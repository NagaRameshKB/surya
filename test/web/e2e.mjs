// Headless Chromium walk through the console against the server at argv[2]. Exits non-zero
// on the first failed expectation. Screenshots go to build/web-e2e/.
import { createRequire } from "node:module";
import { mkdirSync } from "node:fs";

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

  await page.getByRole("link", { name: "Governance Studio" }).click();
  await page.getByTestId("registry-tools").getByText("demo-ops/restart_service").waitFor();
  const locked = await page.getByTestId("registry-tools").getByRole("switch").evaluateAll((els) => els.every((e) => e.disabled));
  expect(locked, "registry risk toggles are read-only");
  await page.getByTestId("environments").getByText("dev").first().waitFor();
  await shot("governance-studio");
  step("Governance Studio: signed registry read-only, environments");

  await page.getByRole("link", { name: "Releases" }).click();
  await page.getByTestId("promotion-path").getByText("dev").first().waitFor();
  // This gateway has no release section: the page says so instead of showing failed requests.
  await page.getByTestId("releases-off").waitFor();
  expect((await page.getByRole("alert").count()) === 0, "no error boxes on the release page");
  await shot("release-manager");
  step("Release Manager");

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
