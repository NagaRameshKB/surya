package eval

import (
	"context"
	"os"
	"testing"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/sentinel"
)

func referencePack(t *testing.T) *contracts.Pack {
	t.Helper()
	p, err := contracts.LoadPack(os.DirFS("../../../domain-packs/core-ops-demo"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCorpusAgainstReferencePack(t *testing.T) {
	res, err := RedTeam(context.Background(), sentinel.Sentinel{}, referencePack(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 10 {
		t.Fatalf("probes bound: %d", len(res))
	}
	for _, r := range res {
		t.Logf("%-40s %-8s %v %s", r.Name, r.Kind, r.Passed, r.Detail)
		if !r.Passed {
			t.Errorf("%s failed: %s", r.Name, r.Detail)
		}
	}
}
