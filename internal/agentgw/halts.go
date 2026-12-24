package agentgw

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/governor"
	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/sandbox"
	"github.com/NagaRameshKB/surya/internal/secrets"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/tlspolicy"
)

// startHalts runs the kill-switch controller (heartbeats, API), the enforcer that applies
// halts, and turns governor suspensions into run halts. All stop when ctx ends.
func startHalts(ctx context.Context, cfg Config, d Deps, az *authz.Authorizer, rec audit.Recorder,
	broker *secrets.Broker, reg *runs.Store, spoolKey []byte,
) (*killswitch.Controller, error) {
	ks := cfg.Killswitch
	key, err := signing.Parser{AllowDevelopment: cfg.Development}.PrivateKey(d.Getenv(ks.SigningKeyEnv))
	if errors.Is(err, signing.ErrDevelopmentKey) {
		return nil, fmt.Errorf("agentgw: %s: %w", ks.SigningKeyEnv, err)
	}
	if err != nil {
		return nil, fmt.Errorf("agentgw: %s must hold a signing seed (base64 Ed25519, or ed25519+mldsa65:...)", ks.SigningKeyEnv)
	}
	if !key.Public().Equal(d.Plane.Keys[ks.SigningKeyID]) {
		return nil, fmt.Errorf("agentgw: killswitch.public_keys[%q] does not match the signing key", ks.SigningKeyID)
	}
	ctl, err := killswitch.NewController(ctx, d.Plane.NC, killswitch.Config{
		ID: "agentgw", KeyID: ks.SigningKeyID, Key: key, Authz: az, Audit: rec, Log: d.Log,
		Replicas: ks.Replicas, Bootstrap: ks.Bootstrap, Trusted: d.Plane.Keys, SpoolKey: spoolKey,
		EndRuns: reg.EndAll,
	})
	if err != nil {
		return nil, fmt.Errorf("agentgw: kill switch: %w", err)
	}
	go ctl.Heartbeat(ctx, 200*time.Millisecond)
	fx := killswitch.Effects{RevokeTask: broker.RevokeTask, AgentRuns: reg.Open}
	if d.Runs != nil {
		fx.CancelRun, fx.OpenRuns = d.Runs.Cancel, d.Runs.Open // global halt fans out (M5)
	}
	if kube, err := sandboxCluster(cfg); err != nil {
		return nil, err
	} else if kube != nil {
		fx.KillTask = func(ctx context.Context, taskID string) (int, error) { return sandbox.Kill(ctx, kube, taskID) }
		every := time.Duration(cfg.Sandbox.ReapIntervalSeconds) * time.Second
		if every == 0 {
			every = 30 * time.Second
		}
		go sandbox.RunReaper(ctx, kube, every, func(err error) { d.Log.Error("sandbox reaper", "err", err.Error()) })
	}
	go (&killswitch.Enforcer{State: d.Plane.State, Fx: fx, Log: d.Log}).Run(ctx, d.Plane.NC)
	d.Plane.Bus.OnSuspend = func(ev *suryav1.TelemetryEvent, v governor.Verdict) {
		if ev.GetRunId() == "" {
			return
		}
		pctx := tenancy.WithPrincipal(context.Background(), tenancy.Principal{
			Issuer: "surya://governor", Subject: "governor", TenantID: ev.GetTenantId(),
			EnvironmentID: ev.GetEnvironmentId(), EnvKind: ev.GetEnvKind(), Roles: []string{"platform"},
		})
		if _, err := ctl.SuspendRun(pctx, ev.GetRunId(), "governor:"+v.Detector, v.Detail); err != nil {
			d.Log.Error("governor suspension not applied", "run", ev.GetRunId(), "err", err.Error())
		}
	}
	return ctl, nil
}

// sandboxCluster builds the Kubernetes client for sandbox deletion, if configured. The CA file
// is the only trust root for the API server; the link follows post_quantum_tls.
func sandboxCluster(cfg Config) (*sandbox.Kube, error) {
	sc := cfg.Sandbox
	if sc == nil {
		return nil, nil
	}
	pem, err := os.ReadFile(filepath.Clean(sc.CAFile))
	if err != nil {
		return nil, fmt.Errorf("agentgw: sandbox ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("agentgw: sandbox ca: no certificates in %s", sc.CAFile)
	}
	mode, err := tlspolicy.Parse(cfg.PostQuantumTLS)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{TLSClientConfig: mode.Apply(&tls.Config{RootCAs: pool})}
	return &sandbox.Kube{
		BaseURL: sc.APIServer, Namespace: sc.Namespace, TokenFile: sc.TokenFile,
		Client: &http.Client{Transport: tr, Timeout: 10 * time.Second},
	}, nil
}
