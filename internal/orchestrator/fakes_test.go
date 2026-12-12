package orchestrator

import (
	"context"
	"sync"

	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/registry/prompts"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// M4 guard fakes: prompt registry, tool risk and the halt controller.

type fakePrompts struct {
	mu  sync.Mutex
	sha string
}

func (f *fakePrompts) Load(context.Context, string) (prompts.Prompt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return prompts.Prompt{SHA256: f.sha}, nil
}

type fakeRisk struct{}

func (fakeRisk) Lookup(_ context.Context, name string) (tools.Tool, error) {
	switch name {
	case "demo-ops/read_metrics":
		return tools.Tool{AccessMode: "read"}, nil
	case "demo-ops/restart_service":
		return tools.Tool{AccessMode: "write"}, nil
	}
	return tools.Tool{}, tools.ErrNotFound
}

type fakeHalts struct {
	mu   sync.Mutex
	runs []string
}

func (f *fakeHalts) SuspendRun(ctx context.Context, run, issuer, reason string) (killswitch.Receipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := tenancy.From(ctx); err != nil {
		return killswitch.Receipt{}, err
	}
	f.runs = append(f.runs, run+" "+issuer)
	return killswitch.Receipt{}, nil
}
