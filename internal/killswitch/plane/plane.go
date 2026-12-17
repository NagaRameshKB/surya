// Package plane assembles the supervision runtime every SURYA process runs (M4): one NATS
// connection, the kill-switch Switch and the governor Bus. It is configured only from
// platform configuration files, never from tenant data.
package plane

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/NagaRameshKB/surya/internal/governor"
	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
)

// Config is the YAML block shared by gatewayconfig and agentgwconfig.
type Config struct {
	// PostQuantumTLS is the process-wide TLS policy (tlspolicy.Parse): "preferred" or "required".
	PostQuantumTLS string `json:"post_quantum_tls"`
	// DatabasePostQuantumTLS overrides PostQuantumTLS for the PostgreSQL link only; it may
	// tighten it ("required") but never loosen it (tlspolicy.ForLink). Empty inherits.
	DatabasePostQuantumTLS string `json:"database_post_quantum_tls"`
	// Development is the -development command-line flag, never a config key (json:"-"): it
	// lets the process load the quick start's development keys (docs/design/quickstart.md).
	Development bool `json:"-"`
	NATS        struct {
		URL       string `json:"url"`
		CredsFile string `json:"creds_file"`
		CAFile    string `json:"ca_file"`
		// CertFile/KeyFile: a client certificate for servers that authenticate clients by
		// certificate (deploy/compose: verify_and_map, per-service publish permissions).
		CertFile string `json:"cert_file"`
		KeyFile  string `json:"key_file"`
	} `json:"nats"`
	Killswitch struct {
		PublicKeys    map[string]string `json:"public_keys"`
		SigningKeyID  string            `json:"signing_key_id"`
		SigningKeyEnv string            `json:"signing_key_env"`
		Bootstrap     bool              `json:"bootstrap"`
		Replicas      int               `json:"replicas"`
	} `json:"killswitch"`
	Governor *struct {
		StormRuns   int     `json:"storm_runs"`
		LoopRepeats int     `json:"loop_repeats"`
		RunCalls    int     `json:"run_calls"`
		MaxDepth    int     `json:"max_depth"`
		CostFactor  float64 `json:"cost_factor"`
		CostFloor   int64   `json:"cost_floor_micro_usd"`
	} `json:"governor"`
}

// CertFiles lists the certificate files the plane loads (devmode.CheckCertFiles).
func (c Config) CertFiles() []string { return []string{c.NATS.CAFile, c.NATS.CertFile} }

// Limits applies the configured overrides to the defaults.
func (c Config) Limits() governor.Limits {
	l := governor.DefaultLimits()
	if g := c.Governor; g != nil {
		set := func(dst *int, v int) {
			if v > 0 {
				*dst = v
			}
		}
		set(&l.StormRuns, g.StormRuns)
		set(&l.LoopRepeats, g.LoopRepeats)
		set(&l.RunCalls, g.RunCalls)
		set(&l.MaxDepth, g.MaxDepth)
		if g.CostFactor > 0 {
			l.CostFactor = g.CostFactor
		}
		if g.CostFloor > 0 {
			l.CostFloor = g.CostFloor
		}
	}
	return l
}

// Plane is the running supervision runtime.
type Plane struct {
	NC     *nats.Conn
	Keys   signing.Keyring
	State  *killswitch.State
	Switch *killswitch.Switch
	Bus    *governor.Bus
}

// Start connects and begins watching. The process is halted until the kill switch confirms
// RESUMED and heartbeats arrive, and the governor denies until its feed is live.
func Start(c Config, log *slog.Logger) (*Plane, error) {
	keys, err := signing.Parser{AllowDevelopment: c.Development}.Keyring(c.Killswitch.PublicKeys)
	if err != nil || len(keys) == 0 {
		return nil, fmt.Errorf("plane: killswitch.public_keys: %w", errors.Join(err, errors.New("at least one key is required")))
	}
	opts := []nats.Option{nats.Name("surya"), nats.MaxReconnects(-1), nats.ReconnectWait(250 * time.Millisecond)}
	secure, err := natsTLS(c)
	if err != nil {
		return nil, err
	}
	opts = append(opts, secure...)
	if c.NATS.CredsFile != "" {
		opts = append(opts, nats.UserCredentials(c.NATS.CredsFile))
	}
	nc, err := nats.Connect(c.NATS.URL, opts...)
	if err != nil {
		return nil, fmt.Errorf("plane: nats: %w", err)
	}
	p := &Plane{NC: nc, Keys: keys, State: killswitch.NewState(keys, time.Second, nil)}
	if p.Switch, err = killswitch.Start(nc, p.State, log); err != nil {
		nc.Close()
		return nil, err
	}
	p.Bus = &governor.Bus{G: governor.New(c.Limits(), nil), Source: source(), Log: log}
	if err := p.Bus.Attach(nc); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

// Close stops watching and disconnects; everything fails closed afterwards.
func (p *Plane) Close() {
	if p.Bus != nil {
		p.Bus.Close()
	}
	if p.Switch != nil {
		p.Switch.Close()
	}
	p.NC.Close()
}

func source() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
