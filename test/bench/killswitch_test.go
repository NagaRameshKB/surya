//go:build bench

// Package bench measures the kill-switch propagation SLA (M4): from the moment a halt is
// issued to the moment a bound context is cancelled in every data-plane process.
package bench

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/killswitch/kstest"
	"github.com/NagaRameshKB/surya/internal/killswitch/plane"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"google.golang.org/protobuf/proto"
)

const (
	procs     = 20  // separate OS processes, each its own NATS connection and KV watchers
	perProc   = 100 // private bound contexts per process; with the trial runs, 3,000 bound in all
	trials    = 50  // run halts; each trial run is also bound in every process, and so many agents
	telemetry = 5000
	sla       = 100 * time.Millisecond
)

var (
	tenant = newUUID()
	env    = newUUID()
)

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// TestMain doubles as the data-plane child when BENCH_CHILD holds the plane config.
func TestMain(m *testing.M) {
	if cfg := os.Getenv("BENCH_CHILD"); cfg != "" {
		child(cfg)
		return
	}
	os.Exit(m.Run())
}

// child binds the shared trial runs and perProc private runs, prints
// "ready", and then one "<run> <unix-nanos>" line per cancelled context.
func child(raw string) {
	var in struct {
		Plane       plane.Config `json:"plane"`
		Tenant, Env string
		Runs        []string
		Agents      []string
	}
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		panic(err)
	}
	p, err := plane.Start(in.Plane, nil)
	if err != nil {
		panic(err)
	}
	defer p.Close()
	for deadline := time.Now().Add(5 * time.Second); p.State.Check("") != nil; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			panic("never running")
		}
	}
	out := make(chan string, perProc+len(in.Runs)+len(in.Agents))
	bind := func(name, key string) {
		ctx, _ := p.State.Bind(context.Background(), key)
		go func() {
			<-ctx.Done()
			out <- fmt.Sprintf("%s %d", name, time.Now().UnixNano())
		}()
	}
	for i := range perProc + len(in.Runs) {
		run := newUUID()
		if i < len(in.Runs) {
			run = in.Runs[i]
		}
		bind(run, killswitch.RunKey(in.Tenant, in.Env, run))
	}
	for _, a := range in.Agents {
		bind(a, killswitch.AgentKey(in.Tenant, in.Env, a))
	}
	fmt.Println("ready")
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); os.Exit(0) }()
	for line := range out {
		fmt.Println(line)
	}
}

type sample struct {
	run string
	at  int64
}

func TestKillSwitchLatency(t *testing.T) {
	rig := kstest.Start(t, nil)
	runs, agents := make([]string, trials), make([]string, trials)
	for i := range runs {
		runs[i], agents[i] = newUUID(), fmt.Sprintf("agent-%d", i)
	}
	raw, _ := json.Marshal(map[string]any{"plane": rig.Cfg, "Tenant": tenant, "Env": env, "Runs": runs, "Agents": agents})
	samples := make(chan sample, procs*perProc*2)
	var ready sync.WaitGroup
	for range procs {
		ready.Add(1)
		cmd := exec.Command(os.Args[0], "-test.run=^$")
		cmd.Env = append(os.Environ(), "BENCH_CHILD="+string(raw))
		stdin, _ := cmd.StdinPipe()
		stdout, _ := cmd.StdoutPipe()
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { stdin.Close(); _ = cmd.Wait() })
		go func() {
			sc := bufio.NewScanner(stdout)
			for sc.Scan() {
				f := strings.Fields(sc.Text())
				if len(f) == 1 && f[0] == "ready" {
					ready.Done()
					continue
				}
				if len(f) == 2 {
					n, _ := strconv.ParseInt(f[1], 10, 64)
					samples <- sample{f[0], n}
				}
			}
		}()
	}
	ready.Wait()
	stop := load(t, rig)
	defer stop()

	ctx := tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "surya://bench", Subject: "bench", TenantID: tenant, EnvironmentID: env, EnvKind: "dev",
		Roles: []string{"platform_operator"}, ACR: "mfa",
	})
	var runLat []time.Duration
	for _, run := range runs {
		t0 := time.Now()
		if _, err := rig.Ctl.SuspendRun(ctx, run, "bench", "latency trial"); err != nil {
			t.Fatal(err)
		}
		runLat = append(runLat, collect(t, samples, procs, t0, run)...)
	}
	var agentLat []time.Duration
	for _, a := range agents {
		t0 := time.Now()
		if _, err := rig.Ctl.HaltAgent(ctx, a, "latency trial"); err != nil {
			t.Fatal(err)
		}
		agentLat = append(agentLat, collect(t, samples, procs, t0, a)...)
	}
	t0 := time.Now()
	if _, err := rig.Ctl.HaltGlobal(ctx, "latency trial"); err != nil {
		t.Fatal(err)
	}
	globalLat := collect(t, samples, procs*perProc, t0, "")
	report(t, "run halt", runLat)
	report(t, "agent stop", agentLat)
	report(t, "global halt", globalLat)
}

// collect waits for n cancellations (of run, or of any run when run is "").
func collect(t *testing.T, ch chan sample, n int, t0 time.Time, run string) []time.Duration {
	t.Helper()
	var out []time.Duration
	timeout := time.After(5 * time.Second)
	for len(out) < n {
		select {
		case s := <-ch:
			if run == "" || s.run == run {
				out = append(out, time.Unix(0, s.at).Sub(t0))
			}
		case <-timeout:
			t.Fatalf("%d of %d contexts cancelled for %q within 5 s", len(out), n, run)
		}
	}
	return out
}

func report(t *testing.T, what string, d []time.Duration) {
	t.Helper()
	slices.Sort(d)
	p := func(q float64) time.Duration { return d[min(len(d)-1, int(q*float64(len(d))))] }
	t.Logf("%s: n=%d p50=%v p99=%v max=%v (SLA p99 < %v)", what, len(d), p(0.5), p(0.99), d[len(d)-1], sla)
	if p(0.99) >= sla {
		t.Errorf("%s p99 %v breaches the %v SLA", what, p(0.99), sla)
	}
}

// load publishes governor telemetry at telemetry events/s on the same NATS server while the
// halts propagate, so the SLA is measured on a busy bus.
func load(t *testing.T, rig *kstest.Rig) func() {
	nc, err := nats.Connect(rig.Cfg.NATS.URL)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := proto.Marshal(&suryav1.TelemetryEvent{
		TenantId: tenant, EnvironmentId: env, Kind: suryav1.TelemetryKind_TELEMETRY_KIND_TOOL_CALL,
		Agent: "bench", RunId: newUUID(), Tool: "read", Source: "bench",
	})
	done := make(chan struct{})
	go func() {
		tick := time.NewTicker(time.Second / telemetry * 10)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				for range 10 {
					_ = nc.Publish("surya.telemetry."+tenant+"."+env, raw)
				}
			}
		}
	}()
	return func() { close(done); nc.Close() }
}
