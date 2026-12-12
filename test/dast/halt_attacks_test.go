//go:build dast

package dast

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/killswitch/kstest"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/testnats"
)

// opTok is a platform operator token for acme; mfa adds a strong acr.
func (at *agentTarget) opTok(sub string, mfa bool, roles ...string) string {
	ids := at.tenants["acme"]
	claims := map[string]any{
		"sub": sub, "surya_tenant": ids[0], "surya_env": ids[1], "surya_env_kind": "dev", "surya_roles": roles,
	}
	if mfa {
		claims["acr"] = "mfa"
	}
	return "Bearer " + at.is.Token(at.t, agentAud, claims)
}

func (at *agentTarget) halted() bool {
	return at.rig.Plane.State.Check("") != nil
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestHaltAbuse: global halt and lift are dual-controlled and MFA-bound; a writer on NATS
// cannot resume the platform or un-halt a run by forging, replaying or deleting values.
func TestHaltAbuse(t *testing.T) {
	at := startAgent(t)
	ctype := "application/json"
	why := `{"reason":"INC-7 runaway agent"}`
	// 1. Global halt: needs platform_operator AND MFA; tenant admins never qualify.
	for name, auth := range map[string]string{
		"no mfa":       at.opTok("pat", false, "platform_operator"),
		"tenant admin": at.opTok("tia", true, "tenant_admin", "operator"),
	} {
		if r := at.send("POST", "/v1/halts/global", auth, ctype, why, nil); r.status != 403 {
			t.Errorf("%s halted the platform: %d %s", name, r.status, r.body)
		}
	}
	if at.halted() {
		t.Fatal("platform halted by an unauthorized caller")
	}
	if r := at.send("POST", "/v1/halts/global", at.opTok("pat", true, "platform_operator"), ctype, why, nil); r.status != 202 {
		t.Fatalf("operator halt %d %s", r.status, r.body)
	}
	waitFor(t, "global halt", at.halted)
	// 2. While halted the data plane refuses work.
	r := at.mcp(at.tok("acme", "alice", "operator"), "read_metrics", "read_metrics", `{"service":"x"}`, nil)
	if c, _ := rpcCode(r); c != -32014 {
		t.Errorf("tool call while halted: %d %s", r.status, r.body)
	}
	a2a := at.send("POST", "/message:send", at.tok("acme", "peer", "operator"), ctype,
		`{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hi"}]}}`, map[string]string{"A2A-Version": "1.0"})
	if a2a.status != 503 {
		t.Errorf("a2a while halted: %d", a2a.status)
	}
	// 3. Lift: requester cannot confirm their own lift; confirmer needs MFA.
	lr := at.send("POST", "/v1/halts/global/lifts", at.opTok("pat", true, "platform_operator"), ctype, `{"reason":"fixed"}`, nil)
	var lift struct {
		ID string `json:"id"`
	}
	if lr.status != 201 || json.Unmarshal([]byte(lr.body), &lift) != nil || lift.ID == "" {
		t.Fatalf("lift request %d %s", lr.status, lr.body)
	}
	for name, auth := range map[string]string{
		"self confirm":   at.opTok("pat", true, "platform_operator"),
		"no mfa":         at.opTok("quinn", false, "platform_operator"),
		"tenant admin":   at.opTok("tia", true, "tenant_admin"),
		"forged lift id": at.opTok("quinn", true, "platform_operator"),
	} {
		id := lift.ID
		if name == "forged lift id" {
			id = "00000000-0000-4000-8000-000000000000"
		}
		if r := at.send("POST", "/v1/halts/global/lifts/"+id+"/confirm", auth, ctype, "", nil); r.status/100 != 4 {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	if !at.halted() {
		t.Fatal("platform resumed without dual control")
	}
	if r := at.send("POST", "/v1/halts/global/lifts/"+lift.ID+"/confirm", at.opTok("quinn", true, "platform_operator"), ctype, "", nil); r.status != 200 {
		t.Fatalf("second operator confirm %d %s", r.status, r.body)
	}
	kstest.WaitRunning(t, at.rig.Plane.State)
	if r := at.send("POST", "/v1/halts/global/lifts/"+lift.ID+"/confirm", at.opTok("quinn", true, "platform_operator"), ctype, "", nil); r.status == 200 {
		t.Error("lift confirmed twice")
	}

	// 4. A NATS writer (stolen creds) without the halt key.
	ctx := context.Background()
	js, err := jetstream.New(testnats.Conn(t, at.rig.Srv))
	if err != nil {
		t.Fatal(err)
	}
	ids := at.tenants["acme"]
	run := "7d8e2c1a-5b6f-4a3e-9c2d-1e0f3a4b5c6d"
	if r := at.send("POST", "/v1/halts/runs/"+run, at.tok("acme", "alice", "operator"), ctype, why, nil); r.status != 202 {
		t.Fatalf("run halt %d %s", r.status, r.body)
	}
	key := killswitch.RunKey(ids[0], ids[1], run)
	waitFor(t, "run halt", func() bool { return at.rig.Plane.State.Check(key) != nil })
	runs, _ := js.KeyValue(ctx, "surya_halt_runs")
	if err := runs.Purge(ctx, key); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if at.rig.Plane.State.Check(key) == nil {
		t.Fatal("deleting the halt value un-halted the run")
	}
	// Cross-tenant: a globex operator's halt of the same id never touches acme's run key.
	if r := at.send("POST", "/v1/halts/runs/"+run, at.tok("globex", "gus", "operator"), ctype, why, nil); r.status != 202 {
		t.Fatalf("globex halt %d", r.status)
	}
	global, _ := js.KeyValue(ctx, "surya_halt_global")
	_, attacker, _ := ed25519.GenerateKey(rand.Reader)
	payload, _ := proto.MarshalOptions{Deterministic: true}.Marshal(&suryav1.HaltPayload{
		Scope: suryav1.HaltScope_HALT_SCOPE_GLOBAL, Action: suryav1.HaltAction_HALT_ACTION_RESUMED,
		Seq: 1 << 40, IssuedBy: "bootstrap", ConfirmedBy: []string{"a", "b"},
	})
	forged, _ := proto.Marshal(&suryav1.SignedHalt{
		Payload: payload, KeyId: kstest.KeyID, Signature: signing.Sign(attacker, "halt", payload),
	})
	if _, err := global.Put(ctx, "state", forged); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "fail closed on a forged global value", at.halted)
	if !strings.Contains(at.send("GET", "/v1/halts/status", at.tok("acme", "alice", "operator"), "", "", nil).body, "halted") {
		t.Error("status does not report the forged value as halted")
	}
}
