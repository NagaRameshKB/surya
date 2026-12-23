package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// TokenExchange mints audience-restricted bearer tokens via OAuth 2.0 Token Exchange
// (RFC 8693). A token whose lifetime exceeds the lease is refused, because a bearer token
// cannot be shortened after issue. With a revocation endpoint the token is returned as the
// credential's Handle, which the broker keeps sealed in the lease row, so any replica can
// revoke it (docs/design/horizontal-scale.md, section 6). It keeps no state of its own.
type TokenExchange struct {
	Endpoint      string // token endpoint
	RevokeURL     string // optional RFC 7009 revocation endpoint
	ClientID      string
	ClientSecret  func(ctx context.Context) (string, error) // e.g. from a SPIFFE-bound source
	SubjectToken  func(ctx context.Context) (string, error) // the workload's own token
	HTTP          *http.Client
	AllowedTarget map[string]string // lease target -> audience; unlisted targets are refused
	Now           func() time.Time  // clock (tests); time.Now when nil
}

func (te *TokenExchange) now() time.Time {
	if te.Now != nil {
		return te.Now()
	}
	return time.Now()
}

func (te *TokenExchange) client() *http.Client {
	if te.HTTP != nil {
		return te.HTTP
	}
	return &http.Client{Timeout: 10 * time.Second}
}

// post sends a form to endpoint. With ClientSecret the client authenticates with HTTP Basic;
// without one (secret_backends configure none) it is a public client that names itself with
// client_id in the form (RFC 6749, section 2.3.1), and the subject token is the proof.
func (te *TokenExchange) post(ctx context.Context, endpoint string, form url.Values) (*http.Response, error) {
	var secret string
	if te.ClientSecret != nil {
		s, err := te.ClientSecret(ctx)
		if err != nil {
			return nil, err
		}
		secret = s
	} else if te.ClientID != "" {
		form.Set("client_id", te.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if te.ClientSecret != nil {
		req.SetBasicAuth(url.QueryEscape(te.ClientID), url.QueryEscape(secret))
	}
	return te.client().Do(req)
}

// Issue exchanges the workload's subject token for one scoped to the target's audience.
func (te *TokenExchange) Issue(ctx context.Context, g Grant) (Credential, error) {
	aud, ok := te.AllowedTarget[g.Target]
	if !ok {
		return Credential{}, fmt.Errorf("target %q is not allowed", g.Target)
	}
	subject, err := te.SubjectToken(ctx)
	if err != nil {
		return Credential{}, err
	}
	resp, err := te.post(ctx, te.Endpoint, url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":        {subject},
		"subject_token_type":   {"urn:ietf:params:oauth:token-type:access_token"},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"audience":             {aud},
		"scope":                {g.Tool},
	})
	if err != nil {
		return Credential{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return Credential{}, fmt.Errorf("token endpoint returned %d", resp.StatusCode)
	}
	var tr struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tr); err != nil || tr.AccessToken == "" {
		return Credential{}, errors.New("token endpoint returned no access_token")
	}
	maxLife := time.Until(g.ExpiresAt) + time.Second
	if tr.ExpiresIn <= 0 || time.Duration(tr.ExpiresIn)*time.Second > maxLife {
		te.revoke(ctx, tr.AccessToken)
		return Credential{}, fmt.Errorf("token lifetime %ds exceeds the lease", tr.ExpiresIn)
	}
	cred := Credential{Kind: "bearer", Secret: tr.AccessToken}
	if te.RevokeURL != "" {
		cred.Handle = []byte(tr.AccessToken)
	}
	return cred, nil
}

// Revoke calls the revocation endpoint with the token from g.Handle. Without a revocation
// endpoint, expiry is the revocation. A live lease without a handle is never confirmed: the
// token may still be valid and nothing here can revoke it, so the error keeps the lease
// unconfirmed and the broker retries until the token has expired.
func (te *TokenExchange) Revoke(ctx context.Context, g Grant) error {
	if te.RevokeURL == "" {
		return nil
	}
	if len(g.Handle) == 0 {
		if te.now().Before(g.ExpiresAt) {
			return fmt.Errorf("lease %s: no revocation handle; the token stays valid until %s",
				g.LeaseID, g.ExpiresAt.UTC().Format(time.RFC3339))
		}
		return nil // expired: the token is no longer valid
	}
	if code := te.revoke(ctx, string(g.Handle)); code != http.StatusOK {
		return fmt.Errorf("revocation endpoint returned %d", code) // kept for a retry
	}
	return nil
}

func (te *TokenExchange) revoke(ctx context.Context, tok string) int {
	if te.RevokeURL == "" {
		return http.StatusOK
	}
	resp, err := te.post(ctx, te.RevokeURL, url.Values{"token": {tok}, "token_type_hint": {"access_token"}})
	if err != nil {
		return 0
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}
