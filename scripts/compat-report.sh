#!/usr/bin/env bash
# Turns the compatibility suite's result files into the published matrix (OSS-04):
#   scripts/compat-report.sh <results dir> <output dir>
# reads llm.json, llm-local.json, llm-vllm.json and mcp.json, writes compat.json, README.md and compat.svg.
# Result files come from jobs that ran third-party code, so they are untrusted: they are checked
# against a fixed shape, and every text is encoded before it is put into Markdown or SVG.
# A missing or malformed file, or a job that failed without naming a failed check, becomes a
# failed row: a run that broke can never look like a pass. JOB_RESULTS may give the results of
# the jobs as "llm=success llm-local=failure llm-vllm=success mcp=success". RUN_URL is linked.
set -euo pipefail
in=${1:?results directory} out=${2:?output directory}
mkdir -p "$out"
today=$(date -u +%F)

shape='
  def text(n): type == "string" and length <= n;
  type == "object" and (.date | type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}$"))
  and (.checks | type == "array" and length >= 1 and length <= 12 and all(text(40)))
  and (.rows | type == "array" and length >= 1 and length <= 40)
  and (.checks as $c | .rows | all(
    (.name | text(80)) and (.version | text(80)) and (.checks | type == "object")
    and ((.checks | keys) - $c == []) and ($c - (.checks | keys) == [])
    and (.checks | all(.[]; (.status | IN("pass","pass_on_retry","fail","not_run","n/a")) and ((.note // "") | text(400))))))'

suites=()
for s in llm llm-local llm-vllm mcp; do
  job=$(tr ' ' '\n' <<<"${JOB_RESULTS:-}" | sed -n "s/^$s=//p")
  f="$in/$s.json" problem=""
  if [[ ! -f "$f" ]]; then problem="the job left no results"
  elif [[ $(stat -c %s "$f") -gt 200000 ]] || ! jq -e "$shape" "$f" >/dev/null 2>&1; then problem="the results are malformed"
  elif [[ -n "$job" && "$job" != success ]] && ! jq -e '[.rows[].checks[] | select(.status == "fail")] | length > 0' "$f" >/dev/null; then
    problem="the job ended with: $job"
  fi
  if [[ -n "$problem" ]]; then
    suites+=("$(jq -nc --arg s "$s" --arg d "$today" --arg p "$problem" '{suite: $s, date: $d, checks: ["Run"],
      rows: [{name: ("The " + $s + " tests"), version: "", checks: {Run: {status: "fail", note: $p}}}]}')")
  else
    suites+=("$(jq -c --arg s "$s" '{suite: $s, date, checks, rows: [.rows[] | {name, version, checks: (.checks | map_values({status, note: (.note // "")}))}]}' "$f")")
  fi
done
# The local model servers run in a job each and share one table, unless one of them left no results.
printf '%s\n' "${suites[@]}" | jq -s --arg run "${RUN_URL:-}" '
  {run: $run, suites: (reduce .[] as $s ([];
    if $s.suite == "llm-vllm" and .[-1].checks == $s.checks and .[-1].date == $s.date
    then .[-1].rows += $s.rows else . + [$s] end))}' > "$out/compat.json"

# enc encodes everything but letters, digits, space and "-", which is safe in both formats.
lib='
  def enc: [explode[] | if . < 32 then 32 else . end
    | if (. >= 48 and . <= 57) or (. >= 65 and . <= 90) or (. >= 97 and . <= 122) or . == 32 or . == 45
      then [.] | implode else "&#\(.);" end] | join("");
  def title: {"llm": "Model providers", "llm-local": "Local model servers", "llm-vllm": "Local model servers (vLLM)", "mcp": "MCP servers"}[.];
  def word: {"pass": "pass", "pass_on_retry": "pass (retry)", "fail": "FAIL", "not_run": "not run", "n/a": "n/a"}[.];'

jq -r "$lib"'
  def mark: {"pass": "✅ pass", "pass_on_retry": "✅ pass on retry", "fail": "❌ **fail**", "not_run": "⚪ not run", "n/a": "n/a"}[.];
  "# SURYA compatibility matrix", "",
  "Written by the nightly [compatibility suite](https://github.com/NagaRameshKB/surya/blob/main/docs/runbooks/compatibility.md)"
  + (if .run == "" then "" else " ([this run](\(.run)))" end) + ". \"Not run\" is not a pass.",
  "The suite marks every model as trusted for tool results so that it can test it. That is not a security rating.",
  (.suites[] | .checks as $c | "", "## \(.suite | title)", "", "Last run: \(.date)", "",
    "| Name | Version | \($c | map(enc) | join(" | ")) |", "|---|---|\($c | map("---|") | join(""))",
    (.rows[] | . as $r | "| \(.name | enc) | \(.version | enc) | \($c | map($r.checks[.].status | mark) | join(" | ")) |"),
    ([.rows[] | .name as $n | .version as $v | [.checks | to_entries[] | select(.value.note != "")] | group_by(.value.note)[]
      | "- \($n | enc) \($v | enc), \(if length == ($c | length) then "all checks" else map(.key | enc) | join(", ") end): \(.[0].value.note | enc)"] | if length > 0 then "", "Notes:", "", .[] else empty end))
' "$out/compat.json" > "$out/README.md"

jq -r "$lib"'
  def colour: {"pass": "#1a7f37", "pass_on_retry": "#1a7f37", "fail": "#cf222e"}[.] // "#6e7781";
  def t(x; y; fill; extra; s): "<text x=\"\(x)\" y=\"\(y)\" fill=\"\(fill)\" \(extra)>\(s)</text>";
  reduce .suites[] as $s ({y: 34, body: []};
    .y as $y | $s.checks as $c
    | .body += [t(20; $y; "#1f2328"; "font-weight=\"600\" font-size=\"15\""; "\($s.suite | title), last run \($s.date)")]
    | .body += [range($c | length) | t(330 + . * 105; $y + 24; "#57606a"; ""; $c[.] | enc)]
    | .body += [range($s.rows | length) as $i | $s.rows[$i] as $r | ($y + 48 + $i * 24) as $ry
        | "<line x1=\"20\" x2=\"960\" y1=\"\($ry - 16)\" y2=\"\($ry - 16)\" stroke=\"#d0d7de\"/>",
          t(20; $ry; "#1f2328"; ""; $r.name | enc), t(215; $ry; "#57606a"; "font-size=\"11\""; $r.version | enc),
          (range($c | length) | $r.checks[$c[.]].status as $st | t(330 + . * 105; $ry; $st | colour; "font-weight=\"600\""; $st | word))]
    | .y = $y + 48 + ($s.rows | length) * 24 + 22)
  | "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"980\" height=\"\(.y - 18)\" viewBox=\"0 0 980 \(.y - 18)\" role=\"img\" aria-label=\"SURYA compatibility matrix\" font-family=\"-apple-system,Segoe UI,Helvetica,Arial,sans-serif\" font-size=\"13\">",
    "<rect width=\"100%\" height=\"100%\" rx=\"8\" fill=\"#ffffff\" stroke=\"#d0d7de\"/>", .body[], "</svg>"
' "$out/compat.json" > "$out/compat.svg"

echo "compat-report: $(jq '[.suites[].rows[].checks[] | select(.status == "fail")] | length' "$out/compat.json") failed checks"
