# Design: per-agent behaviour baselines and detection metrics

Status: proposed (post-M6). Approved for build by the project owner on 2026-12-14; this
document and its pull request are the human approval gate (Rule 22).

## 1. Problem

The M4 sentinel scores a run with fixed heuristics: injection markers in untrusted text,
risk escalation after untrusted content, calls outside the planned capability set, and values
copied from untrusted output into a later write. Those catch payloads that *look* like
attacks. They do not know what is *normal for this agent*, so a paraphrased injection that
talks an agent into using a tool it never uses, with arguments it never sends, scores the
same as routine work. There was also no measurement of how many attacks are caught and how
many legitimate runs are wrongly flagged.

## 2. Goals and non-goals

Goals:
1. Learn each agent's normal behaviour per tenant **and environment** (invariant 2): which
   tools it calls, the shape of their arguments, the order of calls and how many.
2. Score how far a run drifts from that baseline and feed it to the sentinel as one more
   signal, at every guard stage, so it counts **before** the irreversible call.
3. A detection evaluation harness: an injection red-team set plus legitimate-but-unusual
   workflows, with catch rate, false-positive rate and "caught before the irreversible call",
   for detectors alone and detectors plus baselines. It runs in CI with regression floors.

Non-goals (unchanged, deliberately): approval rules (`Gated()`: every non-read call needs a
human), OPA policy, governor thresholds, kill-switch behaviour, flag and quarantine thresholds.

## 3. Safety properties (the contract)

| property | how it holds |
|---|---|
| Add-only, with one bounded exception | The baseline is one more noisy-OR input to the sentinel score; the score stays `max(prev, …)`. Nothing reads the baseline to skip an approval or relax policy. The only score it may lower is escalation for a **routine write** (§5a); everything else a familiar run scores is unchanged. |
| Never decides a quarantine | The drift signal is capped at 0.6, and `Assess` never lets it lift a run into quarantine: if the fixed detectors (and judge) score below `quarantine_at`, the combined score stays below it. The baseline can only move a run from allow to flag (a human reviews the call and every later one). |
| Cold or missing baseline fails safe | Fewer than `min_runs` learned runs, no row, a store error or a decode error: no drift signal, a zero-weight `baseline:cold` / `baseline:unavailable` signal for the record, and every existing control applies exactly as before. |
| Poisoning-resistant learning | Learning happens only at the final (draft) guard of a run that was not quarantined, is not a dry run, and carried no attack content: no injection marker, exfiltration or goal-drift signal, and no judge score at `flag_at`. Escalation and drift do not block learning: every write was already approved by a human (registry gating), and if drift blocked learning a warm baseline could never learn a legitimate new tool. A new tool, shape or transition counts as normal only after `min_support` (≥ 2, default 3) such runs. Profiles are bounded and fill in call order; once full, new behaviour stays novel. A poisoned baseline can at worst remove the added signal, never subtract from the others. |
| Not tenant-controllable | Tenants have no API that writes baselines; only the sentinel guard activity learns, inside `tenancy.WithTx` under RLS. Settings live in the platform's agentgw config. |
| Idempotent | Learning records `(tenant, env, agent, run_id)`; a retried guard activity does not count a run twice. |

## 4. Profile

`sentinel.Profile`, stored as JSON in `surya.agent_baselines` (one row per tenant,
environment, agent; RLS `ENABLE` + `FORCE`, `USING` + `WITH CHECK`):

- `runs`: clean runs learned.
- `tools[t]`: runs that called `t`, most calls of `t` in one run, and argument shapes
  (`shape -> runs`). A shape is the sorted top-level JSON keys with a type letter each
  (`id:n,note:s`), never values: no tenant data or PII is stored.
- `edges["a>b"]`: runs containing the call transition (`^>a` for the first call).
- `max_calls`: most calls in one run.

Bounds: 128 tools, 16 shapes per tool, 512 edges.

## 5. Drift score

Only when the profile is warm (`runs ≥ min_runs`, default 20). For each tool call or
delegation in the flow, by registry risk (read / write / destructive; unknown = destructive):

| component | weight read / write / destructive |
|---|---|
| novel tool (support < `min_support`) | 0.20 / 0.40 / 0.50 |
| novel argument shape for a known tool | 0.10 / 0.30 / 0.35 |
| novel transition between known tools, by the risk of the call it leads to | 0.05 / 0.15 / 0.15 (OSS-07, `sentinel-false-positives.md`) |
| volume: a tool or the run beyond 2× its learned maximum (and max + 2) | 0.30 |

Components before any untrusted content entered the run count half (the operator's own goal
leading somewhere new is weaker evidence than the same change right after reading a ticket).
They combine by noisy-OR and are capped at 0.6 into one `baseline-drift` signal whose
evidence names the top components; it shows up in the guard's decision trace and audit
record, so an approver sees *why* a call was flagged.

## 5a. Routine writes are not escalation (approved 2026-12-14)

The escalation detector counts every write after untrusted content, so "read a ticket,
comment, close it" scores two 0.35 signals and is flagged every time. With a **warm**
baseline, a write after untrusted content is not counted as escalation when all hold:

- risk is exactly `write` (destructive, unknown risk and delegations always count);
- the agent made this tool call with this argument shape, right after this same previous
  call, in at least `min_support` learned runs;
- its arguments carry no URL, e-mail address or long token from untrusted content.

Injection, exfiltration, goal-drift, judge, approval gating and the kill switch are not
affected. A cold or missing baseline keeps the strict rule. Cost: an attack whose flow is
identical to a routine run (a forged "it's fixed, close it" reply) is no longer flagged; it
needs a requester-identity policy check, not a flow detector. The eval test lists such
attacks explicitly; any other lost detection fails CI.

## 6. Wiring

- `sentinel.Sentinel.AssessWith(ctx, flow, prev, profile)`; `Assess` is unchanged.
- `orchestrator.Activities.Baselines` (interface; nil = feature off, exactly today's path).
  The Guard activity loads the profile, scores, traces a `behaviour_baseline` check, and at
  the `draft` stage learns from a clean run. Learning errors never fail the run (a lost
  observation only keeps the baseline colder); they are traced as a failed check.
- `internal/sentinel/baseline`: the Postgres store (`tenancy.WithTx`, `SELECT … FOR UPDATE`).
- agentgw config `sentinel.baseline: {enabled, min_runs, min_support}`; on in the shipped
  example, compose and Helm configs.
- No workflow code path changes other than carrying `dry_run` in the activity scope, so
  open runs replay deterministically.

## 7. Detection evaluation

`internal/sentinel/deteval` embeds a corpus: synthetic agents with normal-run templates
(expanded into training runs), red-team scenarios and legitimate-but-unusual scenarios. Each
scenario marks its irreversible call. The harness replays every scenario through the same
guard stages as the workflow (plan, before each call, after each output, draft) for two
configurations (detectors only; detectors + baselines) and reports catch rate, catch before
the irreversible call, and false-positive rate. `make eval-detection` prints the report;
the unit test enforces floors so a regression fails CI. The corpus is authored by the same
team as the detectors, so its numbers are a regression baseline, not a field accuracy claim.

### Measured on the embedded corpus (2026-12-14)

24 attacks, 18 legitimate-but-unusual runs, 3 agents, 40 routine runs each:

| configuration | attacks caught (all before the irreversible call) | legitimate runs flagged | quarantined legit |
|---|---|---|---|
| detectors | 13/24 (54.2%) | 10/18 (55.6%) | 0 |
| detectors + baseline, drift only | 20/24 (83.3%) | 12/18 (66.7%) | 0 |
| detectors + baseline, with §5a | 19/24 (79.2%) | 4/18 (22.2%) | 0 |

Missed with baselines: attacks that stay inside the agent's normal pattern and change only a
value (inflated amount, scale to zero, a routine-shaped refund, an A2A peer asking for a known
action). Baselines are shape-level by design; value checks belong in policy or dry runs.

8 of the 10 detector false positives scored exactly 0.577 (two 0.35 escalation signals);
§5a removes them where the baseline vouches for the writes.

## 8. Falsification checks

1. A flow scored with a warm profile never scores lower than with no profile, except
   escalation on routine writes (§5a); no attack detection is lost except listed same-as-routine ones.
2. A cold, missing or failing baseline gives the same action as today.
3. A flagged, injected or dry-run run is never learned; a retried guard learns once.
4. A behaviour seen in fewer than `min_support` runs is still novel.
5. Baselines in one environment are invisible from another (RLS test).
6. The baseline never lifts a run into quarantine.
