package main

import (
	"crypto/tls"
	"testing"

	"github.com/NagaRameshKB/surya/internal/agentgw"
	"github.com/NagaRameshKB/surya/internal/tlspolicy"
	"github.com/NagaRameshKB/surya/internal/tlspolicy/tlstest"
)

func TestTemporalTLS(t *testing.T) {
	if c, err := temporalTLS(tlspolicy.Preferred, "temporal.surya.svc:7233", nil); err != nil || c != nil {
		t.Errorf("preferred plaintext: %v %v", c, err)
	}
	if _, err := temporalTLS(tlspolicy.Required, "temporal.surya.svc:7233", nil); err == nil {
		t.Error("required accepted plaintext to a remote Temporal")
	}
	if c, err := temporalTLS(tlspolicy.Required, "127.0.0.1:7233", nil); err != nil || c != nil {
		t.Errorf("required loopback: %v %v", c, err)
	}
	if _, err := temporalTLS(tlspolicy.Required, "no-port", nil); err == nil {
		t.Error("malformed host_port accepted")
	}
	c, err := temporalTLS(tlspolicy.Required, "temporal.surya.svc:7233", &agentgw.ClientTLS{ServerName: "temporal"})
	if err != nil || c.MinVersion != tls.VersionTLS13 || c.ServerName != "temporal" || len(c.CurvePreferences) != 3 {
		t.Errorf("tls: %+v %v", c, err)
	}
}

// TestTemporalClientCertificate (GHSA-vrc3): a frontend that requires mutual TLS gets the
// configured client certificate; an unreadable one is a startup error, never plaintext.
func TestTemporalClientCertificate(t *testing.T) {
	f := tlstest.Issue(t)
	c, err := temporalTLS(tlspolicy.Preferred, "temporal:7233", &agentgw.ClientTLS{ServerName: "temporal", CertFile: f.CertFile, KeyFile: f.KeyFile})
	if err != nil || len(c.Certificates) != 1 || c.MinVersion != tls.VersionTLS13 {
		t.Fatalf("client certificate: %+v %v", c, err)
	}
	if _, err := temporalTLS(tlspolicy.Preferred, "temporal:7233", &agentgw.ClientTLS{CertFile: "/nonexistent.crt", KeyFile: "/nonexistent.key"}); err == nil {
		t.Error("missing client certificate accepted")
	}
}
