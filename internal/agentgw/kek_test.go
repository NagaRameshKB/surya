package agentgw

import (
	"encoding/base64"
	"strings"
	"testing"
)

// kek_env is required: it seals secret-lease revocation handles and the durable halt-audit
// spool. The key must be 32 bytes and a development key is refused without -development.
func TestKEKRequired(t *testing.T) {
	raw := strings.Replace(string(example(t)), "kek_env: SURYA_KEK\n", "", 1)
	if _, err := Parse([]byte(raw)); err == nil || !strings.Contains(err.Error(), "kek_env") {
		t.Fatalf("config without kek_env accepted: %v", err)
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
		k, err := kek(c, func(string) string { return tc.val })
		if (err == nil && len(k) == 32) != tc.ok {
			t.Errorf("value %q dev=%v: key=%d bytes err=%v", tc.val, tc.dev, len(k), err)
		}
	}
}
