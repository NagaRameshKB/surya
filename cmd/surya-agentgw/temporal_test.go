package main

import (
	"crypto/tls"
	"testing"

	"github.com/NagaRameshKB/surya/internal/agentgw"
	"github.com/NagaRameshKB/surya/internal/tlspolicy"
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
