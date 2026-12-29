// Package agentgw assembles cmd/surya-agentgw from its configuration: the MCP gateway,
// the HITL approvals API, the A2A server and the orchestrator worker. (M3)
package agentgw

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/authn"
	"github.com/NagaRameshKB/surya/internal/killswitch/plane"
)

// ClientTLS is an outbound TLS link: trust root (default: system roots) and expected name.
type ClientTLS struct {
	CAFile     string `json:"ca_file"`
	ServerName string `json:"server_name"`
	// CertFile/KeyFile: client certificate for servers that require one (mutual TLS).
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

// Config is the decoded agentgwconfig.v1 document.
type Config struct {
	plane.Config // nats, killswitch (with the controller's signing key), governor (M4)

	Sentinel *struct {
		FlagAt       float64 `json:"flag_at"`
		QuarantineAt float64 `json:"quarantine_at"`
		Judge        bool    `json:"judge"`
		// Behaviour baselines (docs/design/behaviour-baselines.md): add-only drift signal.
		Baseline *struct {
			Enabled    bool `json:"enabled"`
			MinRuns    int  `json:"min_runs"`
			MinSupport int  `json:"min_support"`
		} `json:"baseline"`
	} `json:"sentinel"`
	Listen string `json:"listen"`
	TLS    *struct {
		CertFile string `json:"cert_file"`
		KeyFile  string `json:"key_file"`
	} `json:"tls"`
	OIDC struct {
		Issuer   string `json:"issuer"`
		Audience string `json:"audience"`
		// LaunchAudience is the audience of the tokens that prove who launched a run, and of
		// nothing else (docs/design/launch-proof.md); "" = no launches by a person.
		LaunchAudience string   `json:"launch_audience"`
		AllowedClients []string `json:"allowed_clients"`
		Algorithms     []string `json:"algorithms"`
		// ClaimsFromGroups: quick start only; refused without -development (CheckDevelopment).
		ClaimsFromGroups *authn.GroupClaims `json:"claims_from_groups"`
	} `json:"oidc"`
	DatabaseDSNEnv string            `json:"database_dsn_env"`
	ToolKeys       map[string]string `json:"tool_keys"`
	MCPServers     []struct {
		Name       string `json:"name"`
		Credential string `json:"credential"`
		URL        string `json:"url"`      // "" = any URL the environment allows
		Protocol   string `json:"protocol"` // "" = mcpgw.Version, or mcpgw.VersionLegacy
	} `json:"mcp_servers"`
	SecretBackends []struct {
		Name             string            `json:"name"`
		Kind             string            `json:"kind"`
		TokenEndpoint    string            `json:"token_endpoint"`
		RevokeEndpoint   string            `json:"revoke_endpoint"`
		ClientID         string            `json:"client_id"`
		SubjectTokenFile string            `json:"subject_token_file"`
		Audiences        map[string]string `json:"audiences"`
		Allow            []BackendGrant    `json:"allow"`
	} `json:"secret_backends"`
	// KEKEnv names the environment variable holding the 32-byte key-encryption key (base64).
	// It seals secret-lease revocation handles and the durable halt-audit spool
	// (docs/design/horizontal-scale.md, sections 6 and 7).
	KEKEnv             string `json:"kek_env"`
	CallTimeoutSeconds int    `json:"call_timeout_seconds"`
	HITLTTLSeconds     int    `json:"hitl_ttl_seconds"`
	// LeaseReaperIntervalSeconds: how often expired secret leases are swept (default 30).
	LeaseReaperIntervalSeconds int `json:"lease_reaper_interval_seconds"`
	Temporal                   *struct {
		HostPort           string     `json:"host_port"`
		Namespace          string     `json:"namespace"`
		LLMGatewayConfig   string     `json:"llm_gateway_config"`
		HITLTimeoutSeconds int        `json:"hitl_timeout_seconds"`
		TLS                *ClientTLS `json:"tls"`
	} `json:"temporal"`
	Sandbox *struct {
		APIServer           string `json:"api_server"`
		Namespace           string `json:"namespace"`
		TokenFile           string `json:"token_file"`
		CAFile              string `json:"ca_file"`
		ReapIntervalSeconds int    `json:"reap_interval_seconds"`
	} `json:"sandbox"`
	TokenExchange *struct {
		Endpoint         string `json:"endpoint"`
		SubjectTokenFile string `json:"subject_token_file"`
	} `json:"token_exchange"`
	OTel *struct {
		Endpoint string `json:"endpoint"`
		Service  string `json:"service"`
		Queue    int    `json:"queue"`
	} `json:"otel"`
	Console *struct {
		ClientID          string   `json:"client_id"`
		MaxStreamsPerUser int      `json:"max_streams_per_user"`
		Scopes            []string `json:"scopes"`
	} `json:"console"`
	Release *struct {
		KeyID         string `json:"key_id"`
		SigningKeyEnv string `json:"signing_key_env"`
		GitHub        struct {
			Issuer   string `json:"issuer"`
			Audience string `json:"audience"`
		} `json:"github"`
	} `json:"release"`
	A2A *struct {
		Agent        string   `json:"agent"`
		AllowedTools []string `json:"allowed_tools"`
		// ForceHITLTools: bindings with force_hitl; each must also be in AllowedTools.
		ForceHITLTools []string `json:"force_hitl_tools"`
		CardKID        string   `json:"card_kid"`
		CardKeyEnv     string   `json:"card_key_env"`
		Card           struct {
			Name         string `json:"name"`
			Description  string `json:"description"`
			Version      string `json:"version"`
			URL          string `json:"url"`
			Organization string `json:"organization"`
			OrgURL       string `json:"org_url"`
			Skills       []struct {
				ID          string   `json:"id"`
				Name        string   `json:"name"`
				Description string   `json:"description"`
				Tags        []string `json:"tags"`
			} `json:"skills"`
		} `json:"card"`
	} `json:"a2a"`
}

// CertFiles lists every certificate file the agent gateway loads (devmode.CheckCertFiles),
// except those of the LLM gateway config its worker loads (gwconfig.Config.CertFiles).
func (c Config) CertFiles() []string {
	files := c.Config.CertFiles()
	if c.TLS != nil {
		files = append(files, c.TLS.CertFile)
	}
	if t := c.Temporal; t != nil && t.TLS != nil {
		files = append(files, t.TLS.CAFile, t.TLS.CertFile)
	}
	if s := c.Sandbox; s != nil {
		files = append(files, s.CAFile)
	}
	return files
}

// Load reads and validates a YAML configuration file.
func Load(path string) (Config, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return Config{}, err
	}
	return Parse(raw)
}

// Parse validates YAML against the schema and decodes it.
func Parse(raw []byte) (Config, error) {
	doc, err := contracts.ValidateYAML(contracts.SchemaAgentGWConfig, raw)
	if err != nil {
		return Config{}, fmt.Errorf("agentgw: %w", err)
	}
	js, _ := json.Marshal(doc)
	var c Config
	if err := json.Unmarshal(js, &c); err != nil {
		return Config{}, err
	}
	if c.OIDC.LaunchAudience != "" && c.OIDC.LaunchAudience == c.OIDC.Audience {
		return Config{}, errLaunchAudience
	}
	seen := map[string]bool{}
	for _, s := range c.MCPServers {
		if seen[s.Name] {
			return Config{}, fmt.Errorf("agentgw: duplicate mcp server %q", s.Name)
		}
		seen[s.Name] = true
	}
	names := map[string]bool{}
	for _, b := range c.SecretBackends {
		if names[b.Name] {
			return Config{}, fmt.Errorf("agentgw: duplicate secret backend %q", b.Name)
		}
		names[b.Name] = true
	}
	if c.A2A != nil {
		for _, t := range c.A2A.ForceHITLTools {
			if !slices.Contains(c.A2A.AllowedTools, t) {
				return Config{}, fmt.Errorf("agentgw: a2a force_hitl_tools %q is not in allowed_tools", t)
			}
		}
	}
	return c, nil
}
