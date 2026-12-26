package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"time"
)

// Scopes of the quick start's password grant: the walkthrough talks to surya-agentgw only; a token
// for an outside agent (surya-sdk, surya-langgraph) names both gateways as its audience.
const (
	scopeAgentgw = "openid groups audience:server:client_id:surya-agentgw"
	scopeBoth    = scopeAgentgw + " audience:server:client_id:surya-gw"
)

func (w *walk) scope() string {
	if w.bothGateways {
		return scopeBoth
	}
	return scopeAgentgw
}

// devToken prints an ID token of a quick-start user, valid at surya-gw and surya-agentgw, for
// clients outside SURYA: `SURYA_TOKEN=$(surya dev token --dir <dir> agent)`. Development only:
// the user's password is the quick start's generated one, and the token lives one hour.
//
//	surya dev token --dir <dir> [--dex url] <user>
func devToken(ctx context.Context, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("surya dev token", flag.ContinueOnError)
	fs.SetOutput(errOut)
	dir := fs.String("dir", "", "quick-start directory")
	dex := fs.String("dex", dexIssuer, "Dex issuer URL")
	if err := fs.Parse(args); err != nil || *dir == "" || fs.NArg() != 1 {
		fmt.Fprintln(errOut, "usage: surya dev token --dir <dir> [--dex url] <user>")
		return 2
	}
	user := fs.Arg(0)
	if !slices.ContainsFunc(seedUsers, func(u struct{ name, role string }) bool { return u.name == user }) {
		fmt.Fprintf(errOut, "dev token: %q is not a quick-start user (see surya dev users)\n", user)
		return 2
	}
	w, err := newWalk(filepath.Clean(*dir), "https://unused", false, time.Minute, io.Discard)
	if err != nil {
		fmt.Fprintln(errOut, "dev token:", err)
		return 1
	}
	w.dex, w.bothGateways = *dex, true
	tok, err := w.token(ctx, user)
	if err != nil {
		fmt.Fprintln(errOut, "dev token:", err)
		return 1
	}
	fmt.Fprintln(out, tok)
	return 0
}
