//go:build soak

// Package soak runs the OSS-05 soak (docs/design/horizontal-scale.md, section 8): mixed load
// against the quick start with three replicas of each gateway, replica restarts and
// PostgreSQL outages on a schedule, then end-of-run checks. test/soak/soak.sh brings the stack
// up, runs TestSoak and tears it down; `make test-soak HOURS=2` calls soak.sh.
package soak

import (
	"context"
	"flag"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

var (
	duration     = flag.Duration("soak.duration", 0, "how long the load runs (0 skips TestSoak)")
	reportPath   = flag.String("soak.report", "", "where the JSON report is written")
	qsDir        = flag.String("soak.dir", "../../deploy/compose/.quickstart", "quick-start directory")
	workers      = flag.Int("soak.workers", 4, "concurrent agent-run workers")
	chatWorkers  = flag.Int("soak.chat-workers", 2, "concurrent chat-completion workers")
	haltEvery    = flag.Duration("soak.halt-every", 5*time.Minute, "run halt interval")
	streamEvery  = flag.Duration("soak.stream-every", 2*time.Minute, "stream-limit probe interval")
	restartEvery = flag.Duration("soak.restart-every", 30*time.Minute, "replica restart interval")
	pgEvery      = flag.Duration("soak.pg-every", 3*time.Hour, "PostgreSQL outage interval")
	pgDown       = flag.Duration("soak.pg-down", 2*time.Minute, "PostgreSQL outage length")
	sampleEvery  = flag.Duration("soak.sample-every", time.Minute, "memory sample interval")
	baseline     = flag.Duration("soak.baseline", time.Hour, "memory baseline time (at most half the run)")
	maxGrowth    = flag.Float64("soak.max-growth", 0.10, "allowed working-set growth after the baseline")
	minSuccess   = flag.Float64("soak.min-success", 0.90, "minimum success ratio of runs and chat calls")
	streamLimit  = flag.Int("soak.stream-limit", 4, "console.max_streams_per_user of the stack")
	startEvery   = flag.Duration("soak.start-every", 3*time.Second, "pace of run starts (governor storm limit: 30 a minute)")
	backoff      = flag.Duration("soak.backoff", 5*time.Second, "pause after a failed run")
	progEvery    = flag.Duration("soak.progress-every", time.Hour, "how often progress.json is written beside the report")
)

func TestSoak(t *testing.T) {
	if *duration <= 0 {
		t.Skip("set -soak.duration (test/soak/soak.sh)")
	}
	dir, err := filepath.Abs(*qsDir)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newStack(dir, *startEvery)
	if err != nil {
		t.Fatal(err)
	}
	rep := newReport(*duration)
	refs := []string{container("surya-gw", 1), container("surya-agentgw", 1)}
	started := map[string]string{}
	for _, r := range refs {
		if started[r], err = startedAt(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), *duration)
	defer cancel()
	var wg sync.WaitGroup
	loop := func(every time.Duration, f func(ctx context.Context)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				f(ctx)
				if every > 0 && sleep(ctx, every) != nil {
					return
				}
			}
		}()
	}
	// Workers alternate writes and reads, and tenants every two workers.
	for i := 0; i < *workers; i++ {
		u := tenants[(i/2)%len(tenants)]
		loop(0, func(ctx context.Context) {
			run := s.quarantinedRead
			if i%2 == 0 {
				run = s.approvedWrite
			}
			err := run(ctx, u)
			rep.run(u, err, ctx)
			if err != nil {
				_ = sleep(ctx, *backoff) // a failing platform is measured, not hammered
			}
		})
	}
	var n uint64
	var nmu sync.Mutex
	for i := 0; i < *chatWorkers; i++ {
		loop(200*time.Millisecond, func(ctx context.Context) {
			nmu.Lock()
			n++
			k := n
			nmu.Unlock()
			rep.count("chat", s.chat(ctx, tenants[k%uint64(len(tenants))], k), ctx)
		})
	}
	// Halts and cross-tenant probes alternate tenants (tenancy.go).
	var halts int
	loop(*haltEvery, func(ctx context.Context) {
		u, other := tenants[halts%len(tenants)], tenants[(halts+1)%len(tenants)]
		halts++
		run, err := s.haltedRun(ctx, u)
		rep.halt(run, err, ctx)
		leaks, err := s.crossTenant(ctx, u, other)
		rep.isolation(leaks, err, ctx)
	})
	loop(*streamEvery, func(ctx context.Context) { rep.streamProbe(ctx, s, tenants[0], *streamLimit) })
	var restarts int
	loop(*restartEvery, func(ctx context.Context) {
		if sleep(ctx, *restartEvery/2) == nil { // first restart halfway into the first interval
			name, err := restartReplica(ctx, restarts)
			restarts++
			rep.event("restart "+name, err, ctx)
		}
	})
	for _, at := range outageTimes(*duration, *pgEvery) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if sleep(ctx, at) == nil {
				rep.event("postgres outage", postgresOutage(ctx, *pgDown), ctx)
			}
		}()
	}
	loop(*sampleEvery, func(ctx context.Context) { rep.sample(ctx) })
	progressPath := filepath.Join(filepath.Dir(*reportPath), "progress.json")
	loop(*progEvery, func(context.Context) {
		line, err := rep.progress(progressPath)
		if err != nil {
			line += ": " + err.Error()
		}
		t.Log(line)
	})
	<-ctx.Done()
	wg.Wait()

	// Let leases pass expiry plus the retry grace, the spool drain and slot TTLs (60 s) run.
	t.Log("load stopped; settling before the checks")
	cctx, ccancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer ccancel()
	_ = sleep(cctx, 6*time.Minute)
	rep.sample(cctx)
	base := rep.Started.Add(min(*baseline, *duration/2))
	rep.finish(cctx, s, dir, refs, started, base, *maxGrowth, *minSuccess)
	if err := rep.write(*reportPath); err != nil {
		t.Error(err)
	}
	for _, c := range rep.Checks {
		if !c.OK {
			t.Errorf("FAIL %s: %s", c.Name, c.Detail)
		} else {
			t.Logf("ok   %s: %s", c.Name, c.Detail)
		}
	}
	t.Logf("report (%s): %s", rep.Status, *reportPath)
}

// outageTimes spaces PostgreSQL outages every interval; a run shorter than one interval still
// gets one, halfway through.
func outageTimes(total, every time.Duration) []time.Duration {
	if every <= 0 {
		return nil
	}
	if total <= every {
		return []time.Duration{total / 2}
	}
	var at []time.Duration
	for t := every; t < total; t += every {
		at = append(at, t)
	}
	return at
}
