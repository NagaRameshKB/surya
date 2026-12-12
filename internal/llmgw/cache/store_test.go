package cache

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

type fixture struct {
	db        *testpg.DB
	store     *Store
	devA, prd context.Context
	other     context.Context // second tenant
	part      Digest
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev", "prod": "prod"})
	tid2, envs2 := db.Seed(t, "globex", map[string]string{"dev": "dev"})
	mk := func(tenant, env string) context.Context {
		return tenancy.WithPrincipal(context.Background(), princ(tenant, env, "developer"))
	}
	f := &fixture{db: db, devA: mk(tid, envs["dev"]), prd: mk(tid, envs["prod"]), other: mk(tid2, envs2["dev"])}
	f.store = &Store{DB: db.App, KEK: KEK{ID: "local:test", Key: bytes.Repeat([]byte{9}, 32)}, TTL: time.Hour, Threshold: 0.97}
	p, _ := tenancy.From(f.devA)
	f.part, _ = Partition(testSecret, p, testScope)
	return f
}

func vec(x, y float32) []float32 {
	v := make([]float32, Dims)
	v[0], v[1] = x, y
	return v
}

func (f *fixture) entry(q string, emb []float32) Entry {
	return Entry{
		Partition: f.part, Key: Derive(f.part, "entry", []byte(q)), ModelAlias: "auto",
		ContextDigest: Derive(f.part, "context", nil), Embedding: emb,
	}
}

func TestExactAndSemanticHits(t *testing.T) {
	f := newFixture(t)
	ctx := f.devA
	if _, _, err := f.store.Get(ctx, f.entry("q", vec(1, 0))); !errors.Is(err, ErrMiss) {
		t.Fatalf("empty cache: %v", err)
	}
	if err := f.store.Put(ctx, f.entry("q", vec(1, 0)), []byte("answer")); err != nil {
		t.Fatal(err)
	}
	got, hit, err := f.store.Get(ctx, f.entry("q", nil))
	if err != nil || string(got) != "answer" || hit.Semantic {
		t.Fatalf("exact: %q %+v %v", got, hit, err)
	}
	got, hit, err = f.store.Get(ctx, f.entry("q paraphrased", vec(1, 0.05)))
	if err != nil || string(got) != "answer" || !hit.Semantic || hit.Similarity < 0.97 {
		t.Fatalf("semantic: %q %+v %v", got, hit, err)
	}
	if _, _, err := f.store.Get(ctx, f.entry("unrelated", vec(0, 1))); !errors.Is(err, ErrMiss) {
		t.Fatalf("below threshold must miss: %v", err)
	}
	other := f.entry("q paraphrased", vec(1, 0.05))
	other.ContextDigest = Derive(f.part, "context", []byte("different history"))
	if _, _, err := f.store.Get(ctx, other); !errors.Is(err, ErrMiss) {
		t.Fatalf("different context must miss: %v", err)
	}
	other = f.entry("q paraphrased", vec(1, 0.05))
	other.ModelAlias = "frontier"
	if _, _, err := f.store.Get(ctx, other); !errors.Is(err, ErrMiss) {
		t.Fatalf("different model must miss: %v", err)
	}
}

// Even with the victim's partition and entry key, another tenant or environment reads nothing.
func TestIsolationWithForgedKeys(t *testing.T) {
	f := newFixture(t)
	e := f.entry("q", vec(1, 0))
	if err := f.store.Put(f.devA, e, []byte("acme dev secret")); err != nil {
		t.Fatal(err)
	}
	for name, ctx := range map[string]context.Context{"other tenant": f.other, "prod env": f.prd} {
		if err := f.store.Put(ctx, f.entry("seed", nil), []byte("x")); err != nil { // give it a DEK
			t.Fatal(err)
		}
		if got, _, err := f.store.Get(ctx, e); !errors.Is(err, ErrMiss) {
			t.Errorf("%s read %q (err %v)", name, got, err)
		}
	}
}

func TestTamperMoveAndCryptoErasure(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	e := f.entry("q", nil)
	if err := f.store.Put(f.devA, e, []byte("v1")); err != nil {
		t.Fatal(err)
	}
	// An attacker with table access flips a ciphertext byte.
	if _, err := f.db.Admin.Exec(ctx, `UPDATE surya.llm_cache SET ciphertext = set_byte(ciphertext, 0, get_byte(ciphertext, 0) # 1)`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.store.Get(f.devA, e); !errors.Is(err, ErrMiss) {
		t.Fatalf("tampered entry served: %v", err)
	}
	// Re-seal, then move the row under a different entry key in the same partition.
	if err := f.store.Put(f.devA, e, []byte("v2")); err != nil {
		t.Fatal(err)
	}
	moved := f.entry("other question", nil)
	if _, err := f.db.Admin.Exec(ctx, `UPDATE surya.llm_cache SET entry_key = $1`, moved.Key[:]); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.store.Get(f.devA, moved); !errors.Is(err, ErrMiss) {
		t.Fatalf("moved entry served: %v", err)
	}
	// Keep a "backup" of the sealed rows, erase the key, restore the rows: still unreadable.
	if err := f.store.Put(f.devA, e, []byte("v3")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Admin.Exec(ctx, `CREATE TABLE backup AS SELECT * FROM surya.llm_cache`); err != nil {
		t.Fatal(err)
	}
	if err := EraseEnvironmentKey(f.devA, f.db.App); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Put(f.devA, f.entry("fresh", nil), []byte("new key")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Admin.Exec(ctx, `INSERT INTO surya.llm_cache SELECT * FROM backup ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	if got, _, err := f.store.Get(f.devA, e); !errors.Is(err, ErrMiss) {
		t.Fatalf("restored backup readable after erasure: %q %v", got, err)
	}
	if _, err := f.db.Admin.Exec(ctx, `UPDATE surya.tenant_data_keys SET kek_id = 'other'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.store.Get(f.devA, f.entry("fresh", nil)); !errors.Is(err, ErrKey) {
		t.Fatalf("unknown KEK: %v", err)
	}
}

func TestNoPrincipalFailsClosed(t *testing.T) {
	f := newFixture(t)
	if err := f.store.Put(context.Background(), f.entry("q", nil), []byte("x")); !errors.Is(err, tenancy.ErrNoPrincipal) {
		t.Fatal(err)
	}
	bad := *f.store
	bad.KEK.Key = []byte("short")
	if err := bad.Put(f.devA, f.entry("q", nil), []byte("x")); err == nil {
		t.Fatal("short KEK accepted")
	}
}

func TestPlanCacheReadOnlyOnly(t *testing.T) {
	f := newFixture(t)
	pack, err := contracts.LoadPack(os.DirFS("../../../domain-packs/core-ops-demo"))
	if err != nil {
		t.Fatal(err)
	}
	risk := PackRisk(pack)
	plans := Plans{Store: f.store, Risk: risk}
	read := []PlanStep{{Tool: "demo-ops/read_metrics", Args: []byte(`{"service":"api"}`)}}
	if _, err := plans.Get(f.devA, f.part, []byte("goal")); !errors.Is(err, ErrMiss) {
		t.Fatalf("empty: %v", err)
	}
	if err := plans.Put(f.devA, f.part, []byte("goal"), read); err != nil {
		t.Fatal(err)
	}
	got, err := plans.Get(f.devA, f.part, []byte("goal"))
	if err != nil || len(got) != 1 || got[0].Tool != "demo-ops/read_metrics" {
		t.Fatalf("%v %v", got, err)
	}
	for name, steps := range map[string][]PlanStep{
		"write":   append(read, PlanStep{Tool: "demo-ops/restart_service"}),
		"unknown": {{Tool: "demo-ops/drop_database"}},
		"empty":   nil,
	} {
		if err := plans.Put(f.devA, f.part, []byte(name), steps); !errors.Is(err, ErrNotCacheable) {
			t.Errorf("%s plan cached: %v", name, err)
		}
	}
	// The registry reclassifies read_metrics as write: the cached plan is no longer served.
	reclassified := Plans{Store: f.store, Risk: func(tool string) (contracts.ToolSpec, bool) {
		s, ok := risk(tool)
		s.AccessMode = "write"
		return s, ok
	}}
	if _, err := reclassified.Get(f.devA, f.part, []byte("goal")); !errors.Is(err, ErrNotCacheable) {
		t.Fatalf("reclassified tool still served: %v", err)
	}
	if _, err := plans.Get(f.prd, f.part, []byte("goal")); !errors.Is(err, ErrMiss) {
		t.Fatalf("plan visible across environments: %v", err)
	}
}
