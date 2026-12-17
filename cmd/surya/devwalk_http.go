package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// token signs user in at Dex with the password grant (quick-start CLI client only).
func (w *walk) token(ctx context.Context, user string) (string, error) {
	if t := w.tokens[user]; t != "" {
		return t, nil
	}
	form := url.Values{
		"grant_type": {"password"}, "username": {user + userDomain},
		"password": {w.sec["QUICKSTART_PASSWORD_"+strings.ToUpper(user)]},
		"scope":    {"openid groups audience:server:client_id:surya-agentgw"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.dex+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.SetBasicAuth("surya-quickstart-cli", w.sec["DEX_CLIENT_SECRET"])
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	raw, err := w.do(req)
	if err != nil {
		return "", fmt.Errorf("sign in as %s: %w", user, err)
	}
	var r struct {
		IDToken string `json:"id_token"`
	}
	if json.Unmarshal(raw, &r) != nil || r.IDToken == "" {
		return "", fmt.Errorf("sign in as %s: no token", user)
	}
	w.tokens[user] = r.IDToken
	return r.IDToken, nil
}

func (w *walk) do(req *http.Request) ([]byte, error) {
	resp, err := w.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err == nil && resp.StatusCode/100 != 2 {
		err = fmt.Errorf("%s %s: %d %s", req.Method, req.URL.Path, resp.StatusCode, bytes.TrimSpace(raw))
	}
	return raw, err
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}
