package plane_test

import (
	"errors"
	"testing"

	"github.com/NagaRameshKB/surya/internal/governor"
	"github.com/NagaRameshKB/surya/internal/killswitch/kstest"
	"github.com/NagaRameshKB/surya/internal/killswitch/plane"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
)

func TestStartFailsClosedOnBadConfig(t *testing.T) {
	rig := kstest.Start(t, nil)
	c := rig.Cfg
	c.Killswitch.PublicKeys = nil
	if _, err := plane.Start(c, nil); err == nil {
		t.Error("no keys accepted")
	}
	c.Killswitch.PublicKeys = map[string]string{"k": "!!"}
	if _, err := plane.Start(c, nil); err == nil {
		t.Error("malformed key accepted")
	}
	// A development key (the quick start's) is refused unless the process runs -development.
	dev, err := signing.GenerateDevKey(signing.HybridMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	c = rig.Cfg
	c.Killswitch.PublicKeys = map[string]string{"halt:dev": dev.Public().String()}
	if _, err := plane.Start(c, nil); !errors.Is(err, signing.ErrDevelopmentKey) {
		t.Errorf("development key accepted without -development: %v", err)
	}
	c.Development = true
	if p, err := plane.Start(c, nil); err != nil {
		t.Errorf("development key refused with -development: %v", err)
	} else {
		p.Close()
	}
	c = rig.Cfg
	c.NATS.URL = "nats://127.0.0.1:1"
	if _, err := plane.Start(c, nil); err == nil {
		t.Error("unreachable NATS accepted")
	}
	c = rig.Cfg
	c.NATS.CredsFile = "/nonexistent.creds"
	if _, err := plane.Start(c, nil); err == nil {
		t.Error("missing creds file accepted")
	}
	// The rig's own plane is running, its bus is live and a second plane closes cleanly.
	p, err := plane.Start(rig.Cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	kstest.WaitRunning(t, p.State)
	p.Close()
	if p.State.Check("") == nil {
		t.Error("closed plane still reports running")
	}
}

func TestLimits(t *testing.T) {
	var c plane.Config
	if c.Limits() != governor.DefaultLimits() {
		t.Fatal("defaults changed without a governor block")
	}
	c.Governor = &struct {
		StormRuns   int     `json:"storm_runs"`
		LoopRepeats int     `json:"loop_repeats"`
		RunCalls    int     `json:"run_calls"`
		MaxDepth    int     `json:"max_depth"`
		CostFactor  float64 `json:"cost_factor"`
		CostFloor   int64   `json:"cost_floor_micro_usd"`
	}{StormRuns: 7, LoopRepeats: 2, RunCalls: 9, MaxDepth: 1, CostFactor: 3, CostFloor: 10}
	l := c.Limits()
	if l.StormRuns != 7 || l.LoopRepeats != 2 || l.RunCalls != 9 || l.MaxDepth != 1 || l.CostFactor != 3 || l.CostFloor != 10 {
		t.Fatalf("%+v", l)
	}
	c.Governor.StormRuns = -1
	if c.Limits().StormRuns != governor.DefaultLimits().StormRuns {
		t.Error("non-positive override applied")
	}
}
