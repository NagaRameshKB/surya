package llmgw

import "net/http"

// noRedirect returns a copy of c that never follows a redirect. Provider requests carry the
// API key (x-api-key is not stripped on a cross-host redirect, as Authorization is), so a
// provider or an endpoint in between must not be able to send them elsewhere.
func noRedirect(c *http.Client) *http.Client {
	cp := http.Client{}
	if c != nil {
		cp = *c
	}
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &cp
}
