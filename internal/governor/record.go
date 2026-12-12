package governor

import (
	"fmt"
	"time"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
)

// record counts an admitted event and evaluates the detectors it feeds. Callers hold mu.
func (g *Governor) record(ev *suryav1.TelemetryEvent, now time.Time) Verdict {
	g.events++
	if g.events%1024 == 0 {
		g.sweep(now)
	}
	if run := ev.GetRunId(); run != "" {
		g.seen[run] = now
	}
	switch ev.GetKind() {
	case suryav1.TelemetryKind_TELEMETRY_KIND_RUN_START:
		return g.storm(ev, now)
	case suryav1.TelemetryKind_TELEMETRY_KIND_TOOL_CALL:
		return g.toolCall(ev, now)
	case suryav1.TelemetryKind_TELEMETRY_KIND_LLM_CALL:
		return g.spend(ev, now)
	}
	return allow
}

func (g *Governor) storm(ev *suryav1.TelemetryEvent, now time.Time) Verdict {
	k := "storm:" + scope(ev) + "/" + ev.GetAgent()
	w := g.storms[k]
	if w == nil {
		w = newWindow(g.lim.StormRuns + 1)
		g.storms[k] = w
	}
	w.add(now, g.lim.StormWindow, 1)
	if w.count(now, g.lim.StormWindow) > g.lim.StormRuns {
		g.throttled[k] = now.Add(g.lim.Cooldown)
		return verdict(throttle, "trigger-storm", k,
			fmt.Sprintf("more than %d run starts in %v", g.lim.StormRuns, g.lim.StormWindow))
	}
	return allow
}

func (g *Governor) toolCall(ev *suryav1.TelemetryEvent, now time.Time) Verdict {
	run := ev.GetRunId()
	if run == "" {
		return allow // interactive calls outside a run are rate-limited by the edge
	}
	sig := ev.GetTool() + "\x00" + ev.GetArgsSha256()
	if g.loops[run] == nil {
		g.loops[run] = map[string]int{}
	}
	g.loops[run][sig]++
	if g.loops[run][sig] >= g.lim.LoopRepeats {
		return g.mark(ev, verdict(suspend, "tool-loop", run,
			fmt.Sprintf("%s called %d times with identical arguments", ev.GetTool(), g.loops[run][sig])))
	}
	w := g.runCalls[run]
	if w == nil {
		w = newWindow(g.lim.RunCalls + 1)
		g.runCalls[run] = w
	}
	w.add(now, g.lim.RunWindow, 1)
	if w.count(now, g.lim.RunWindow) > g.lim.RunCalls {
		return g.mark(ev, verdict(suspend, "run-flood", run,
			fmt.Sprintf("more than %d tool calls in %v", g.lim.RunCalls, g.lim.RunWindow)))
	}
	return allow
}

// spend adds a completed call's cost to the tenant-environment minute bucket. A minute whose
// spend exceeds max(factor × EWMA baseline, floor) throttles further LLM calls.
func (g *Governor) spend(ev *suryav1.TelemetryEvent, now time.Time) Verdict {
	k := "cost:" + scope(ev)
	c := g.costs[k]
	if c == nil {
		c = &cost{start: now}
		g.costs[k] = c
	}
	for now.Sub(c.start) >= time.Minute { // roll closed minutes into the baseline
		c.baseline = g.lim.CostAlpha*float64(c.cur) + (1-g.lim.CostAlpha)*c.baseline
		c.cur = 0
		c.start = c.start.Add(time.Minute)
		if now.Sub(c.start) > time.Hour { // long idle: jump ahead
			c.start = now
		}
	}
	c.cur += max(ev.GetCostMicroUsd(), 0)
	limit := max(g.lim.CostFactor*c.baseline, float64(g.lim.CostFloor))
	if float64(c.cur) > limit {
		g.throttled[k] = now.Add(g.lim.Cooldown)
		return verdict(throttle, "cost-spike", k,
			fmt.Sprintf("minute spend %d micro-USD over limit %.0f", c.cur, limit))
	}
	return allow
}

// sweep drops state of idle runs and keys so memory stays bounded.
func (g *Governor) sweep(now time.Time) {
	for run, at := range g.seen {
		if now.Sub(at) > g.lim.MaxTrackedAge {
			delete(g.seen, run)
			delete(g.loops, run)
			delete(g.runCalls, run)
			delete(g.suspended, run)
		}
	}
	for k, w := range g.storms {
		if now.Sub(w.last()) > g.lim.MaxTrackedAge {
			delete(g.storms, k)
		}
	}
	for k, until := range g.throttled {
		if now.After(until) {
			delete(g.throttled, k)
		}
	}
	for k, c := range g.costs {
		if now.Sub(c.start) > g.lim.MaxTrackedAge {
			delete(g.costs, k)
		}
	}
}
