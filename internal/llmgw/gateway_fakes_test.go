package llmgw

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/llmgw/budget"
	"github.com/NagaRameshKB/surya/internal/llmgw/cache"
	"github.com/NagaRameshKB/surya/internal/llmgw/router"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

type fakeAuthz struct {
	allow bool
	err   error
}

func (f fakeAuthz) Decide(context.Context, string, authz.Resource) (authz.Decision, error) {
	return authz.Decision{Allow: f.allow, Reasons: []string{"nope"}}, f.err
}

type auditEntry struct {
	ev            audit.Event
	providerCalls int
}

type fakeAudit struct {
	mu      sync.Mutex
	failOn  string
	events  []auditEntry
	counter func() int
}

func (f *fakeAudit) Record(_ context.Context, ev audit.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ev.Type == f.failOn {
		return errors.New("ledger down")
	}
	n := 0
	if f.counter != nil {
		n = f.counter()
	}
	f.events = append(f.events, auditEntry{ev, n})
	return nil
}

func (f *fakeAudit) types() string {
	var s []string
	for _, e := range f.events {
		s = append(s, e.ev.Type)
	}
	return strings.Join(s, ",")
}

type fakeBudget struct {
	headroom, reserved, spent int64
	headErr, resErr           error
	settled                   int
	payer                     budget.Agent // of the last reservation
}

func (f *fakeBudget) Headroom(context.Context, budget.Agent) (int64, error) {
	return f.headroom, f.headErr
}

func (f *fakeBudget) Reserve(_ context.Context, a int64, who budget.Agent) (budget.Reservation, error) {
	f.payer = who
	if f.resErr != nil {
		return budget.Reservation{}, f.resErr
	}
	f.reserved += a
	return budget.Reservation{ID: "r", Amount: a}, nil
}

func (f *fakeBudget) Settle(_ context.Context, r budget.Reservation, actual int64) error {
	f.reserved -= r.Amount
	f.spent += actual
	f.settled++
	return nil
}

type fakeCache struct {
	m        map[cache.Digest][]byte
	sem      map[string][]byte // semantic matches, only when semantic is set
	getErr   error
	semantic bool
	puts     int
}

func (f *fakeCache) Get(_ context.Context, e cache.Entry) ([]byte, cache.Hit, error) {
	if f.getErr != nil {
		return nil, cache.Hit{}, f.getErr
	}
	if v, ok := f.m[e.Key]; ok {
		return v, cache.Hit{}, nil
	}
	// Like the real store, a semantic match filters only on partition, model and context;
	// the fake embedder makes every last turn look the same.
	if v, ok := f.sem[semKey(e)]; ok && f.semantic && e.Embedding != nil {
		return v, cache.Hit{Semantic: true, Similarity: 1}, nil
	}
	return nil, cache.Hit{}, cache.ErrMiss
}

func semKey(e cache.Entry) string {
	return string(e.Partition[:]) + e.ModelAlias + string(e.ContextDigest[:])
}

func (f *fakeCache) Put(_ context.Context, e cache.Entry, v []byte) error {
	f.puts++
	f.m[e.Key] = v
	if e.Embedding != nil {
		if f.sem == nil {
			f.sem = map[string][]byte{}
		}
		f.sem[semKey(e)] = v
	}
	return nil
}

type fakeEmbed struct{ err error }

func (f fakeEmbed) Embed(context.Context, string) ([]float32, error) {
	return make([]float32, cache.Dims), f.err
}

type gwFixture struct {
	gw            *Gateway
	local, secure *fakeProvider
	audit         *fakeAudit
	budget        *fakeBudget
	cache         *fakeCache
	ctx           context.Context
}

func newGW(t *testing.T) *gwFixture {
	t.Helper()
	f := &gwFixture{
		local:  &fakeProvider{reply: "local answer"},
		secure: &fakeProvider{reply: "hardened answer"},
		budget: &fakeBudget{headroom: 1_000_000_000},
		cache:  &fakeCache{m: map[cache.Digest][]byte{}},
	}
	f.audit = &fakeAudit{counter: func() int { return f.local.Calls() + f.secure.Calls() }}
	small := router.Model{Name: "local", Tier: suryav1.ModelTier_MODEL_TIER_SMALL, InPerMTok: 100_000, OutPerMTok: 100_000, ContextWindow: 32000}
	hard := router.Model{Name: "secure", Tier: suryav1.ModelTier_MODEL_TIER_MID, Hardened: true, InPerMTok: 2_000_000, OutPerMTok: 10_000_000, ContextWindow: 200000}
	f.gw = &Gateway{
		Authz: fakeAuthz{allow: true}, Audit: f.audit, Budget: f.budget, Cache: f.cache,
		Embedder: fakeEmbed{}, Router: &router.Router{Models: []router.Model{small, hard}},
		Models: map[string]ModelEntry{
			"local":  {Model: small, Upstream: "llama3", Provider: f.local},
			"secure": {Model: hard, Upstream: "claude-sonnet-5-5", Provider: f.secure},
		},
		Failover:    &Failover{},
		CacheSecret: make([]byte, 32), Scope: cache.Scope{CommitSHA: strings.Repeat("a", 40), PolicyVersion: strings.Repeat("b", 64)},
		DefaultMaxTokens: 256, MaxTokensCap: 4096,
	}
	f.ctx = tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp", Subject: "u", TenantID: "11111111-1111-1111-1111-111111111111",
		EnvironmentID: "22222222-2222-2222-2222-222222222222", EnvKind: "dev", Roles: []string{"developer"},
	})
	return f
}

func userCall(s string) Call { return Call{Messages: []Message{{Role: RoleUser, Content: s}}} }
