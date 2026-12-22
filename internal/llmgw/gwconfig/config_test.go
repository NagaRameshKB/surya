package gwconfig

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/devmode"
)

func TestExampleConfigParses(t *testing.T) {
	c, err := Load("../../../deploy/gateway/gateway.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Models) != 5 || c.Cache.Embedder != "bge-small" || c.Router.MaxTokensCap != 16000 {
		t.Fatalf("%+v", c)
	}
	if _, err := Load("/nonexistent.yaml"); err == nil {
		t.Fatal("missing file accepted")
	}
}

func mutate(t *testing.T, from, to string) error {
	t.Helper()
	raw, err := os.ReadFile("../../../deploy/gateway/gateway.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), from) {
		t.Fatalf("fixture lacks %q", from)
	}
	_, err = Parse([]byte(strings.Replace(string(raw), from, to, 1)))
	return err
}

func TestConfigRejectsUnsafeValues(t *testing.T) {
	cases := map[string][2]string{
		"inline api key":         {"api_key_env: ANTHROPIC_API_KEY", "api_key: sk-live-123"},
		"plain http to internet": {"http://vllm.models.svc:8000/v1", "http://evil.example.com/v1"},
		"anthropic over http":    {"base_url: https://api.anthropic.com\n    upstream_model: claude-sonnet-5-5", "base_url: http://localhost:8080\n    upstream_model: claude-sonnet-5-5"},
		"http issuer":            {"issuer: https://keycloak", "issuer: http://keycloak"},
		"lowercase env name":     {"kek_env: SURYA_GW_KEK", "kek_env: surya_gw_kek"},
		"low semantic threshold": {"semantic_threshold: 0.97", "semantic_threshold: 0.5"},
		"duplicate model":        {"name: qwen-mid", "name: llama-small"},
		"unknown embedder":       {"embedder: bge-small", "embedder: nope"},
		"bad commit":             {`commit_sha: "0000000000000000000000000000000000000000"`, "commit_sha: 12345"},
		"yaml syntax":            {"kind: GatewayConfig", "kind: [GatewayConfig"},
		"unknown pq tls mode":    {"post_quantum_tls: preferred", "post_quantum_tls: off"},
		"hmac jwt algorithm":     {"algorithms: [RS256, ES256, EdDSA]", "algorithms: [RS256, HS256]"},
		"none jwt algorithm":     {"algorithms: [RS256, ES256, EdDSA]", "algorithms: [none]"},
		"empty nats ca file":     {"nats: {url:", "nats: {ca_file: \"\", url:"},
		"model tls over http":    {"base_url: http://vllm.models.svc:8000/v1", "base_url: http://vllm.models.svc:8000/v1\n    tls: {ca_file: /ca.crt}"},
		"model tls without ca":   {"base_url: http://vllm.models.svc:8000/v1", "base_url: https://vllm.models.svc:8443/v1\n    tls: {cert_file: /c, key_file: /k}"},
		"model tls cert no key":  {"base_url: http://vllm.models.svc:8000/v1", "base_url: https://vllm.models.svc:8443/v1\n    tls: {ca_file: /ca.crt, cert_file: /c}"},
		"model tls unknown key":  {"base_url: http://vllm.models.svc:8000/v1", "base_url: https://vllm.models.svc:8443/v1\n    tls: {ca_file: /ca.crt, insecure: true}"},
		"thinking on openai":     {"upstream_model: Qwen/Qwen3-32B", "upstream_model: Qwen/Qwen3-32B\n    thinking: always"},
		"unknown thinking":       {"thinking: always", "thinking: never"},
		"anthropic effort none":  {"effort: medium", "effort: none"},
		"anthropic token field":  {"effort: medium", "max_tokens_field: max_tokens"},
		"anthropic signatures":   {"effort: medium", "tool_call_signatures: true"},
		"unknown token field":    {"upstream_model: Qwen/Qwen3-32B", "upstream_model: Qwen/Qwen3-32B\n    max_tokens_field: tokens"},
	}
	for name, c := range cases {
		if err := mutate(t, c[0], c[1]); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestConfigAcceptsModelTLS(t *testing.T) {
	if err := mutate(t, "base_url: http://vllm.models.svc:8000/v1",
		"base_url: https://vllm.models.svc:8443/v1\n    tls: {ca_file: /ca.crt, cert_file: /c, key_file: /k}"); err != nil {
		t.Fatal(err)
	}
}

func TestKey32(t *testing.T) {
	env := map[string]string{
		"OK": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "SHORT": "AAAA", "BAD": "!!",
		"DEV": "dev:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}
	get := func(k string) string { return env[k] }
	if k, err := key32(get, "OK", false); err != nil || len(k) != 32 {
		t.Fatal(err)
	}
	for _, n := range []string{"SHORT", "BAD", "MISSING"} {
		if _, err := key32(get, n, false); err == nil {
			t.Errorf("%s accepted", n)
		}
	}
	// Development secrets (quick start): refused unless the process runs with -development.
	if _, err := key32(get, "DEV", false); !errors.Is(err, devmode.ErrRefused) {
		t.Errorf("development key accepted without the flag: %v", err)
	}
	if k, err := key32(get, "DEV", true); err != nil || len(k) != 32 {
		t.Errorf("development key with the flag: %v", err)
	}
}
