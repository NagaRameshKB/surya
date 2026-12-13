package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/registry/signing"
)

func TestKeysCommand(t *testing.T) {
	cli := func(input string, args ...string) (int, string, string) {
		stdin = strings.NewReader(input)
		var out, errOut bytes.Buffer
		code := run(context.Background(), args, &out, &errOut, func(string) string { return "" })
		return code, out.String(), errOut.String()
	}
	for _, alg := range []string{"ed25519", "ed25519+mldsa65"} {
		code, out, _ := cli("", "keys", "generate", "--alg", alg)
		var pub, seed string
		for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
			if v, ok := strings.CutPrefix(l, "public "); ok {
				pub = v
			}
			if v, ok := strings.CutPrefix(l, "seed "); ok {
				seed = v
			}
		}
		k, err := signing.ParsePrivateKey(seed)
		if code != 0 || err != nil || k.Public().String() != pub || string(k.Alg()) != alg {
			t.Fatalf("%s: code %d err %v", alg, code, err)
		}
		if code, out, _ := cli(seed+"\n", "keys", "public"); code != 0 || strings.TrimSpace(out) != pub {
			t.Errorf("%s: keys public = %d %q", alg, code, out)
		}
	}
	if code, out, _ := cli("", "keys", "generate"); code != 0 || !strings.Contains(out, "public ed25519+mldsa65:") {
		t.Errorf("default algorithm is not hybrid: %s", out)
	}
	for _, args := range [][]string{{"keys"}, {"keys", "rotate"}, {"keys", "generate", "--alg", "rsa"}, {"keys", "generate", "--bogus"}} {
		if code, _, _ := cli("", args...); code != 2 {
			t.Errorf("%v accepted", args)
		}
	}
	if code, _, _ := cli("not a seed\n", "keys", "public"); code != 1 {
		t.Error("bad seed accepted")
	}
}
