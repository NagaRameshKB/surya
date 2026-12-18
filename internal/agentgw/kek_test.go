package agentgw

import (
	"encoding/base64"
	"strings"
	"testing"
)

// A secret backend with a revocation endpoint needs kek_env (its handles are sealed in the
// lease row so any replica can revoke); the key must be 32 bytes and a development key is
// refused without -development.
func TestKEKForRevocationHandles(t *testing.T) {
	raw := strings.Replace(string(example(t)), "kek_env: SURYA_KEK\n", "", 1)
	raw = strings.Replace(raw, "    subject_token_file:", "    revoke_endpoint: https://idp.example.internal/revoke\n    subject_token_file:", 1)
	if _, err := Parse([]byte(raw)); err == nil || !strings.Contains(err.Error(), "kek_env is required") {
		t.Fatalf("revoke_endpoint without kek_env accepted: %v", err)
	}
	c, err := Parse(example(t))
	if err != nil || c.KEKEnv != "SURYA_KEK" {
		t.Fatalf("shipped example must set kek_env: %q %v", c.KEKEnv, err)
	}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for _, tc := range []struct {
		val string
		dev bool
		ok  bool
	}{
		{key, false, true},
		{"", false, false},
		{base64.StdEncoding.EncodeToString(make([]byte, 16)), false, false},
		{"dev:" + key, false, false},
		{"dev:" + key, true, true},
	} {
		c.Development = tc.dev
		s, err := handleSealer(c, func(string) string { return tc.val })
		if (err == nil && s != nil) != tc.ok {
			t.Errorf("value %q dev=%v: sealer=%v err=%v", tc.val, tc.dev, s != nil, err)
		}
	}
	c.KEKEnv = ""
	if s, err := handleSealer(c, nil); s != nil || err != nil {
		t.Errorf("no kek_env must mean no sealer: %v %v", s, err)
	}
}
