package main

import (
	"crypto/tls"
	"fmt"
	"net"

	"github.com/NagaRameshKB/surya/internal/agentgw"
	"github.com/NagaRameshKB/surya/internal/tlspolicy"
)

// temporalTLS returns the client TLS config for the Temporal frontend, or nil for plaintext.
// Plaintext to a host that is not loopback is refused when post_quantum_tls is required.
func temporalTLS(mode tlspolicy.Mode, hostPort string, cfg *agentgw.ClientTLS) (*tls.Config, error) {
	if cfg != nil {
		return mode.Client(cfg.CAFile, cfg.ServerName)
	}
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		return nil, fmt.Errorf("temporal host_port: %w", err)
	}
	if !mode.PlaintextAllowed(host) {
		return nil, fmt.Errorf("temporal %s is plaintext; post_quantum_tls: required needs temporal.tls", hostPort)
	}
	return nil, nil
}
