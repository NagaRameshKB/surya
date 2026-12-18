package gwconfig

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/NagaRameshKB/surya/internal/killswitch/kstest"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

// /readyz is 200 once the halt plane has synced and 503 once shutdown starts (draining), so a
// scaled-up pod gets traffic only when it knows the halt state. A halter that cannot report
// sync is never ready.
func TestReadyz(t *testing.T) {
	db := testpg.New(t)
	srv, _ := fakeLLM(t)
	rig := kstest.Start(t, nil)
	ready := func(h http.Handler) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/readyz", nil))
		return w.Code
	}
	pass := func(h http.Handler) http.Handler { return h }
	ctx, cancel := context.WithCancel(context.Background())
	h, err := Build(ctx, testConfig(srv.URL), Deps{
		DB: db.App, Authn: pass, Getenv: env(nil), HTTP: srv.Client(), Halt: rig.Plane.State, Gov: rig.Plane.Bus,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := ready(h); got != 200 {
		t.Fatalf("synced gateway not ready: %d", got)
	}
	cancel()
	if got := ready(h); got != 503 {
		t.Fatalf("draining gateway still ready: %d", got)
	}
	h, err = Build(context.Background(), testConfig(srv.URL), Deps{
		DB: db.App, Authn: pass, Getenv: env(nil), HTTP: srv.Client(), Halt: openHalt{}, Gov: rig.Plane.Bus,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := ready(h); got != 503 {
		t.Fatalf("a halter without Synced must not be ready: %d", got)
	}
}
