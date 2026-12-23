//go:build chaos

package chaos

import "testing"

// In an environment that requires registration, a gateway that cannot read the registry
// refuses the call: it never falls back to letting the caller through.
func TestPostgresOutageUnregisteredStayOut(t *testing.T) {
	tg := start(t)
	tg.db.RequireRegistration(t, tg.env)
	stranger := tg.tok("stranger", "agent_client")
	if r := tg.call(stranger, "read_metrics"); ok(r) {
		t.Fatalf("baseline: unregistered agent served: %s", r.body)
	}
	tg.pg.cut()
	for range 5 {
		if r := tg.call(stranger, "read_metrics"); ok(r) {
			t.Fatalf("served with the registry unreachable: %s", r.body)
		}
		if r := tg.send("POST", "/v1/runs", stranger, `{"agent":"w"}`, nil); r.status != 503 {
			t.Fatalf("run with the registry unreachable: %d %s", r.status, r.body)
		}
	}
	tg.pg.restore()
	waitFor(t, "a plain denial once the registry is back", func() bool {
		return tg.send("POST", "/v1/runs", stranger, `{"agent":"w"}`, nil).status == 403
	})
	if n := tg.up.calls.Load(); n != 0 {
		t.Fatalf("an unregistered agent reached the tool %d times", n)
	}

	gw := startGW(t)
	gw.db.RequireRegistration(t, gw.env)
	if r := gw.chat(); r.status != 403 {
		t.Fatalf("baseline model call: %d %s", r.status, r.body)
	}
	gw.pg.cut()
	if r := gw.chat(); r.status == 200 {
		t.Fatalf("model answered with the registry unreachable: %s", r.body)
	}
	if n := gw.model.calls.Load(); n != 0 {
		t.Fatalf("an unregistered agent reached the model %d times", n)
	}
}
