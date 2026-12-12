package governor

import (
	"slices"
	"sync"
	"time"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
)

// Limits are platform configuration. Tenants and agents never set them.
type Limits struct {
	StormRuns     int           // run starts per (tenant, env, agent) per StormWindow
	StormWindow   time.Duration //
	Cooldown      time.Duration // throttle duration for storms and cost spikes
	LoopRepeats   int           // identical (tool, args) calls per run that suspend it
	RunCalls      int           // tool calls per run per RunWindow
	RunWindow     time.Duration //
	MaxDepth      int           // delegation chain length
	CostFactor    float64       // spike: minute spend > factor × EWMA baseline
	CostFloor     int64         // and > floor (micro-USD)
	CostAlpha     float64       // EWMA weight of the latest minute
	MaxTrackedAge time.Duration // state for keys idle longer than this is dropped
}

// DefaultLimits are the M4-design §3 defaults.
func DefaultLimits() Limits {
	return Limits{
		StormRuns: 30, StormWindow: time.Minute, Cooldown: 5 * time.Minute, LoopRepeats: 3,
		RunCalls: 20, RunWindow: time.Minute, MaxDepth: 3, CostFactor: 5, CostFloor: 1_000_000,
		CostAlpha: 0.3, MaxTrackedAge: time.Hour,
	}
}

// Verdict is the governor's decision for one event.
type Verdict struct {
	Action   suryav1.GovernorAction
	Detector string
	Key      string
	Detail   string
}

// Allowed reports whether the event may proceed.
func (v Verdict) Allowed() bool { return v.Action == suryav1.GovernorAction_GOVERNOR_ACTION_ALLOW }

var allow = Verdict{Action: suryav1.GovernorAction_GOVERNOR_ACTION_ALLOW}

type cost struct {
	start    time.Time
	cur      int64
	baseline float64
}

// Governor holds sliding-window state. It is safe for concurrent use and never touches
// Postgres; every replica builds the same state from the shared telemetry stream.
type Governor struct {
	lim Limits
	now func() time.Time

	mu        sync.Mutex
	healthy   bool
	storms    map[string]*window
	runCalls  map[string]*window
	loops     map[string]map[string]int
	costs     map[string]*cost
	throttled map[string]time.Time // key -> until
	suspended map[string]Verdict   // run id -> why
	seen      map[string]time.Time // run id -> last event, for sweeping
	events    int
}

// New returns a governor. It is unhealthy (denies everything) until SetHealthy(true).
func New(lim Limits, now func() time.Time) *Governor {
	if now == nil {
		now = time.Now
	}
	return &Governor{
		lim: lim, now: now, storms: map[string]*window{}, runCalls: map[string]*window{},
		loops: map[string]map[string]int{}, costs: map[string]*cost{}, throttled: map[string]time.Time{},
		suspended: map[string]Verdict{}, seen: map[string]time.Time{},
	}
}

// SetHealthy records whether the telemetry feed is live (fail closed when it is not).
func (g *Governor) SetHealthy(ok bool) {
	g.mu.Lock()
	g.healthy = ok
	g.mu.Unlock()
}

func scope(ev *suryav1.TelemetryEvent) string {
	return ev.GetTenantId() + "/" + ev.GetEnvironmentId()
}

func verdict(a suryav1.GovernorAction, det, key, detail string) Verdict {
	return Verdict{Action: a, Detector: det, Key: key, Detail: detail}
}

const (
	throttle = suryav1.GovernorAction_GOVERNOR_ACTION_THROTTLE
	suspend  = suryav1.GovernorAction_GOVERNOR_ACTION_SUSPEND
)

// Admit decides a local event before it happens and, when allowed, records it.
func (g *Governor) Admit(ev *suryav1.TelemetryEvent) Verdict {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.healthy {
		return verdict(throttle, "governor-unavailable", "", "telemetry feed is down (fail closed)")
	}
	if v, ok := g.suspended[ev.GetRunId()]; ok && ev.GetRunId() != "" {
		return v
	}
	now := g.now()
	for _, k := range throttleKeys(ev) {
		if until, ok := g.throttled[k]; ok && now.Before(until) {
			return verdict(throttle, "cooldown", k, "throttled until "+until.UTC().Format(time.RFC3339))
		}
	}
	if v := g.chain(ev); !v.Allowed() {
		return g.mark(ev, v)
	}
	return g.record(ev, now)
}

// Observe records an event another process admitted; a resulting suspension is returned so
// the controller host can halt the run.
func (g *Governor) Observe(ev *suryav1.TelemetryEvent) Verdict {
	g.mu.Lock()
	defer g.mu.Unlock()
	if v := g.chain(ev); !v.Allowed() {
		return g.mark(ev, v)
	}
	return g.record(ev, g.now())
}

func throttleKeys(ev *suryav1.TelemetryEvent) []string {
	switch ev.GetKind() {
	case suryav1.TelemetryKind_TELEMETRY_KIND_RUN_START:
		return []string{"storm:" + scope(ev) + "/" + ev.GetAgent()}
	case suryav1.TelemetryKind_TELEMETRY_KIND_LLM_CALL:
		return []string{"cost:" + scope(ev)}
	}
	return nil
}

// chain checks delegation depth and cycles. For A2A_DELEGATE, Chain is the chain so far
// (ending with the delegating agent) and Tool names the target agent; for RUN_START of a
// delegated run, Chain is the upstream chain and Agent is the agent being started.
func (g *Governor) chain(ev *suryav1.TelemetryEvent) Verdict {
	full := slices.Clone(ev.GetChain())
	switch ev.GetKind() {
	case suryav1.TelemetryKind_TELEMETRY_KIND_A2A_DELEGATE:
		full = append(full, ev.GetTool())
	case suryav1.TelemetryKind_TELEMETRY_KIND_RUN_START:
		if len(full) > 0 {
			full = append(full, ev.GetAgent())
		}
	}
	if len(full) < 2 {
		return allow
	}
	for i, a := range full {
		if a == "" || slices.Contains(full[i+1:], a) {
			return verdict(suspend, "delegation-cycle", ev.GetRunId(), "agent "+a+" appears twice in its own delegation chain")
		}
	}
	if len(full)-1 > g.lim.MaxDepth {
		return verdict(throttle, "delegation-depth", ev.GetRunId(), "delegation chain longer than the platform limit")
	}
	return allow
}

// mark records a suspension so later events of the run are refused. Callers hold mu.
func (g *Governor) mark(ev *suryav1.TelemetryEvent, v Verdict) Verdict {
	if v.Action == suspend && ev.GetRunId() != "" {
		g.suspended[ev.GetRunId()] = v
	}
	return v
}
