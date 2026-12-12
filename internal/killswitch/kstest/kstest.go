// Package kstest starts a running supervision plane for tests (M4): an in-process NATS
// server, a kill-switch controller (bootstrapped RESUMED) with heartbeats, and a Plane whose
// Switch has confirmed RESUMED. Tests only.
package kstest

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/killswitch/plane"
	"github.com/NagaRameshKB/surya/internal/testnats"
)

// KeyID is the halt-signing key id used by Rig.
const KeyID = "halt-test"

// Rig is a running plane and its controller.
type Rig struct {
	Srv   *server.Server
	Plane *plane.Plane
	Ctl   *killswitch.Controller
	Cfg   plane.Config
	Seed  string // base64 Ed25519 seed of the halt key (for configs that name an env var)
}

type nopAudit struct{}

func (nopAudit) Record(context.Context, audit.Event) error { return nil }

// Start returns a running rig. au may be nil (audit discarded).
func Start(t testing.TB, au killswitch.Auditor) *Rig {
	t.Helper()
	if au == nil {
		au = nopAudit{}
	}
	srv := testnats.Server(t)
	pub, priv := testnats.Key(t)
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctl, err := killswitch.NewController(context.Background(), testnats.Conn(t, srv), killswitch.Config{
		ID: "test", KeyID: KeyID, Key: priv, Authz: az, Audit: au, Bootstrap: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); ctl.Close() })
	go ctl.Heartbeat(ctx, 100*time.Millisecond)
	var c plane.Config
	c.NATS.URL = srv.ClientURL()
	c.Killswitch.PublicKeys = map[string]string{KeyID: base64.StdEncoding.EncodeToString(pub)}
	p, err := plane.Start(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	WaitRunning(t, p.State)
	return &Rig{Srv: srv, Plane: p, Ctl: ctl, Cfg: c, Seed: base64.StdEncoding.EncodeToString(priv.Seed())}
}

// WaitRunning waits until st reports the platform running.
func WaitRunning(t testing.TB, st *killswitch.State) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for st.Check("") != nil {
		if time.Now().After(deadline) {
			t.Fatalf("kill switch never confirmed RESUMED: %v", st.Check(""))
		}
		time.Sleep(5 * time.Millisecond)
	}
}
