package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/NagaRameshKB/surya/internal/registry/signing"
)

// keysCommand generates and inspects signing keys (docs/runbooks/key-rotation.md):
//
//	surya keys generate [--alg ed25519|ed25519+mldsa65]   prints "public <key>" and "seed <seed>"
//	surya keys public < seed                              prints the public key of a seed
//
// The seed is a secret: capture it into the secret store, never a file in the repository.
func keysCommand(args []string, in io.Reader, out, errOut io.Writer) int {
	if len(args) == 1 && args[0] == "public" {
		line, err := bufio.NewReader(in).ReadString('\n')
		if err != nil && err != io.EOF {
			fmt.Fprintln(errOut, err)
			return 1
		}
		k, err := signing.ParsePrivateKey(line)
		if err != nil {
			fmt.Fprintln(errOut, "keys public: stdin is not a signing seed")
			return 1
		}
		fmt.Fprintln(out, k.Public())
		return 0
	}
	if len(args) == 0 || args[0] != "generate" {
		fmt.Fprintln(errOut, "usage: surya keys generate [--alg ed25519|ed25519+mldsa65] | surya keys public < seed")
		return 2
	}
	fs := flag.NewFlagSet("surya keys generate", flag.ContinueOnError)
	fs.SetOutput(errOut)
	alg := fs.String("alg", string(signing.HybridMLDSA65), "ed25519 or ed25519+mldsa65 (hybrid post-quantum)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	k, err := signing.GenerateKey(signing.Alg(*alg))
	if err != nil {
		fmt.Fprintf(errOut, "keys generate: unknown algorithm %q\n", *alg)
		return 2
	}
	fmt.Fprintf(out, "public %s\nseed %s\n", k.Public(), k.Seed())
	return 0
}

var stdin io.Reader = os.Stdin
