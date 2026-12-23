package agents_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/regtest"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

const record = `{"apiVersion":"surya.dev/v1","kind":"Agent","name":"refunds","runtime":"external",
	"purpose":"Reads refund requests.","owner":{"team":"pay","contact":"pay@example.com","operators":["u-1"]},
	"tools":[{"tool":"pay/read","force_hitl":true}],"local_tools":["tax"],
	"budget":{"monthly_limit_micro_usd":200,"per_run_limit_micro_usd":20},
	"limits":{"max_run_minutes":60,"max_tool_calls":9},
	"artifact":{"version":"sha256:abc","review_url":"https://example.com/pr/1"}}`

var src = agents.Source{Pack: "payments", CommitSHA: strings.Repeat("a", 40), BundleDigest: "sha256:" + strings.Repeat("b", 64)}

type fixture struct {
	db   *testpg.DB
	reg  *agents.Registry
	key  signing.PrivateKey
	tid  string
	envs map[string]string
}

func setup(t *testing.T) *fixture {
	t.Helper()
	db := testpg.New(t)
	f := &fixture{db: db}
	f.tid, f.envs = db.Seed(t, "acme", map[string]string{"dev": "dev", "prod": "prod"})
	keys, priv := regtest.Keys(t)
	f.key = signing.Ed25519Private(priv)
	f.reg = &agents.Registry{DB: db.App, Keys: keys}
	return f
}

func (f *fixture) ctx(env string) context.Context {
	return regtest.Ctx(f.tid, f.envs[env], env, "rel", "tenant_admin")
}

func (f *fixture) register(env, doc string) error {
	ctx := f.ctx(env)
	return tenancy.WithTx(ctx, f.db.App, func(tx pgx.Tx) error {
		return f.reg.RegisterTx(ctx, tx, []byte(doc), src, regtest.KeyID, f.key)
	})
}

func TestRegisterAndList(t *testing.T) {
	f := setup(t)
	if err := f.register("dev", record); err != nil {
		t.Fatal(err)
	}
	list, err := f.reg.List(f.ctx("dev"))
	if err != nil || len(list) != 1 {
		t.Fatalf("%+v %v", list, err)
	}
	a := list[0]
	if !a.Verified || !a.Active || !a.External() || a.Owner.Team != "pay" || a.Budget.PerRunLimitMicroUSD != 20 ||
		a.Source != src || !a.Tools[0].ForceHITL || a.Artifact.Version != "sha256:abc" || a.RegisteredAt.IsZero() {
		t.Fatalf("%+v", a)
	}
	if list, err := f.reg.List(f.ctx("prod")); err != nil || len(list) != 0 {
		t.Fatalf("another environment sees the record: %+v %v", list, err)
	}
	if err := f.register("dev", strings.Replace(record, "Reads refund requests.", "Reads all refund requests.", 1)); err != nil {
		t.Fatal(err)
	}
	if list, _ := f.reg.List(f.ctx("dev")); len(list) != 1 || list[0].Purpose != "Reads all refund requests." {
		t.Fatalf("replacing the record: %+v", list)
	}
	var n int
	if err := f.db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.audit_records
		WHERE event_type = 'agent.registered'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("audit records %d %v", n, err)
	}
}

func TestRegisterRefuses(t *testing.T) {
	f := setup(t)
	for name, doc := range map[string]string{
		"not JSON": "{", "unknown field": strings.Replace(record, `"kind"`, `"evil":1,"kind"`, 1), "bad name": strings.Replace(record, `"refunds"`, `"Refunds"`, 1),
	} {
		if err := f.register("dev", doc); !errors.Is(err, agents.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	other, err := signing.GenerateKey(signing.HybridMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	trusted := f.key
	f.key = other
	if err := f.register("dev", record); !errors.Is(err, signing.ErrSignature) {
		t.Errorf("untrusted key: %v", err)
	}
	f.key = trusted
	if list, err := f.reg.List(f.ctx("dev")); err != nil || len(list) != 0 {
		t.Fatalf("a refused record was stored: %+v %v", list, err)
	}
	if err := f.reg.RegisterTx(context.Background(), nil, []byte(record), src, regtest.KeyID, f.key); err == nil {
		t.Error("registered without a tenant")
	}
	if _, err := f.reg.List(context.Background()); err == nil {
		t.Error("listed without a tenant")
	}
}

// An edited or copied row is listed as unverified, and none of its content is returned.
func TestEditedRecordIsNotTrusted(t *testing.T) {
	f := setup(t)
	for name, edit := range map[string]string{
		"budget raised":   `UPDATE surya.agent_registry SET record = replace(record, '200', '900')`,
		"moved to a pack": `UPDATE surya.agent_registry SET pack_name = 'other'`,
		"version":         `UPDATE surya.agent_registry SET commit_sha = repeat('c', 40)`,
		"bundle":          `UPDATE surya.agent_registry SET bundle_digest = 'sha256:' || repeat('c', 64)`,
		"renamed":         `UPDATE surya.agent_registry SET name = 'other'`,
		"key":             `UPDATE surya.agent_registry SET key_id = 'k2'`,
		"other env":       `UPDATE surya.agent_registry SET environment_id = '` + f.envs["prod"] + `'`,
	} {
		if err := f.register("dev", record); err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.Admin.Exec(context.Background(), edit); err != nil {
			t.Fatal(name, err)
		}
		env := "dev"
		if name == "other env" {
			env = "prod"
		}
		list, err := f.reg.List(f.ctx(env))
		if err != nil || len(list) != 1 || list[0].Verified || list[0].Active || list[0].Purpose != "" || list[0].Budget != nil {
			t.Errorf("%s: %+v %v", name, list, err)
		}
		if _, err := f.db.Admin.Exec(context.Background(), `DELETE FROM surya.agent_registry`); err != nil {
			t.Fatal(err)
		}
	}
}
