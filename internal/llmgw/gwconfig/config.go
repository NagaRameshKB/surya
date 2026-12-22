// Package gwconfig loads the surya-gw configuration (contracts/jsonschema/gatewayconfig.v1.json)
// and wires the gateway from it. Secrets are read from the environment variables the file
// names; they never appear in the file itself. (M2)
package gwconfig

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/authn"
	"github.com/NagaRameshKB/surya/internal/devmode"
	"github.com/NagaRameshKB/surya/internal/killswitch/plane"
)

// Model is one configured model endpoint.
type Model struct {
	Name              string `json:"name"`
	Provider          string `json:"provider"` // openai_compatible | anthropic
	BaseURL           string `json:"base_url"`
	UpstreamModel     string `json:"upstream_model"`
	APIKeyEnv         string `json:"api_key_env"`
	Tier              string `json:"tier"`
	InjectionHardened bool   `json:"injection_hardened"`
	Embedding         bool   `json:"embedding"`
	InPerMTok         int64  `json:"input_micro_usd_per_mtok"`
	OutPerMTok        int64  `json:"output_micro_usd_per_mtok"`
	ContextWindow     int64  `json:"context_window_tokens"`
	P50LatencyMS      int64  `json:"p50_latency_ms"`
	Effort            string `json:"effort"`
	// Provider differences (docs/design/compatibility-suite.md); each default suits local servers.
	MaxTokensField     string `json:"max_tokens_field"`     // openai_compatible: max_tokens | max_completion_tokens
	ToolCallSignatures bool   `json:"tool_call_signatures"` // openai_compatible: Gemini 3 thought signatures
	Thinking           string `json:"thinking"`             // anthropic: always = the model cannot turn it off
	// TLS trusts an internal CA for this model only, and may present a client certificate
	// (deploy/compose: the Ollama TLS relay). Needs an https:// base_url.
	TLS *ModelTLS `json:"tls"`
}

// ModelTLS is a model link's own trust root and optional client certificate.
type ModelTLS struct {
	CAFile   string `json:"ca_file"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

// Config mirrors gatewayconfig.v1.json.
type Config struct {
	plane.Config // nats, killswitch, governor (M4)

	Listen string `json:"listen"`
	TLS    *struct {
		CertFile string `json:"cert_file"`
		KeyFile  string `json:"key_file"`
	} `json:"tls"`
	OIDC struct {
		Issuer         string   `json:"issuer"`
		Audience       string   `json:"audience"`
		AllowedClients []string `json:"allowed_clients"`
		Algorithms     []string `json:"algorithms"`
		// ClaimsFromGroups: quick start only; refused without -development (CheckDevelopment).
		ClaimsFromGroups *authn.GroupClaims `json:"claims_from_groups"`
	} `json:"oidc"`
	DatabaseDSNEnv string            `json:"database_dsn_env"`
	KEKEnv         string            `json:"kek_env"`
	CacheKeyEnv    string            `json:"cache_key_env"`
	CommitSHA      string            `json:"commit_sha"`
	PromptKeys     map[string]string `json:"prompt_keys"`
	Cache          struct {
		Enabled           bool    `json:"enabled"`
		TTLSeconds        int64   `json:"ttl_seconds"`
		SemanticThreshold float64 `json:"semantic_threshold"`
		Embedder          string  `json:"embedder"`
	} `json:"cache"`
	Router struct {
		LatencySLAms int64 `json:"latency_sla_ms"`
		MaxTokensCap int   `json:"max_tokens_cap"`
	} `json:"router"`
	Models []Model `json:"models"`
}

// CertFiles lists every certificate file the gateway loads (devmode.CheckCertFiles).
func (c Config) CertFiles() []string {
	files := c.Config.CertFiles()
	if c.TLS != nil {
		files = append(files, c.TLS.CertFile)
	}
	for _, m := range c.Models {
		if m.TLS != nil {
			files = append(files, m.TLS.CAFile, m.TLS.CertFile)
		}
	}
	return files
}

// Load reads and schema-validates a YAML configuration file.
func Load(path string) (Config, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return Config{}, err
	}
	return Parse(raw)
}

// Parse validates YAML against the gateway config schema and decodes it.
func Parse(raw []byte) (Config, error) {
	doc, err := contracts.DecodeYAML(raw)
	if err != nil {
		return Config{}, fmt.Errorf("gwconfig: %w", err)
	}
	if err := contracts.Validate(contracts.SchemaGatewayConfig, doc); err != nil {
		return Config{}, fmt.Errorf("gwconfig: %w", err)
	}
	js, err := json.Marshal(doc)
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(js, &c); err != nil {
		return Config{}, err
	}
	seen := map[string]bool{}
	for _, m := range c.Models {
		if seen[m.Name] {
			return Config{}, fmt.Errorf("gwconfig: duplicate model %q", m.Name)
		}
		seen[m.Name] = true
	}
	if c.Cache.Embedder != "" && !seen[c.Cache.Embedder] {
		return Config{}, fmt.Errorf("gwconfig: embedder %q is not a configured model", c.Cache.Embedder)
	}
	return c, nil
}

// key32 decodes a base64 32-byte secret from the named environment variable. A development
// value ("dev:" prefix) is refused unless dev is set (-development).
func key32(getenv func(string) string, name string, dev bool) ([]byte, error) {
	v := getenv(name)
	if v == "" {
		return nil, fmt.Errorf("gwconfig: %s is not set", name)
	}
	v, err := devmode.Secret(name, v, dev)
	if err != nil {
		return nil, fmt.Errorf("gwconfig: %w", err)
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("gwconfig: %s must be 32 bytes, base64-encoded", name)
	}
	return b, nil
}
