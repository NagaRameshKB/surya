//go:build compat

package compat

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// maxCalls bounds the requests one provider row can send, whatever the tests or the model do.
// SURYA's budget ledger and the cap in the provider's console are the other two limits.
const maxCalls = 25

// guard sits between the gateway and a provider. It counts requests, refuses more than
// maxCalls, repeats one that got 429 or 5xx once, and remembers why a request failed: the
// gateway hides provider errors from its callers, but this suite has to report them.
type guard struct {
	next  http.RoundTripper
	pause time.Duration // before the repeat, unless the provider names a time

	mu    sync.Mutex
	total int
	again bool
	why   string
	raw   bytes.Buffer // what the provider streamed
}

func (g *guard) reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.again, g.why = false, ""
	g.raw.Reset()
}

// events counts the stream events that the provider sent since the last reset, so that a failed
// streaming check can say whether the provider or the gateway joined the text.
func (g *guard) events() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return bytes.Count(g.raw.Bytes(), []byte("data:"))
}

// Write keeps a copy of a stream; maxTokens bounds its size.
func (g *guard) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.raw.Write(p)
}

func (g *guard) calls() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.total
}

func (g *guard) retried() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.again
}

// explain adds the provider's own error to err. row.run cleans the text before it is kept.
func (g *guard) explain(err error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err == nil || g.why == "" {
		return err
	}
	return fmt.Errorf("%w; the provider said: %s", err, g.why)
}

func (g *guard) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := g.once(r)
	if err != nil || (resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500) || r.GetBody == nil {
		return resp, err
	}
	wait := g.pause
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s >= 0 {
		wait = min(time.Duration(s)*time.Second, 30*time.Second)
	}
	select {
	case <-r.Context().Done():
		return resp, nil
	case <-time.After(wait):
	}
	_ = resp.Body.Close()
	body, err := r.GetBody()
	if err != nil {
		return nil, err
	}
	r = r.Clone(r.Context())
	r.Body = body
	g.mu.Lock()
	g.again = true
	g.mu.Unlock()
	return g.once(r)
}

func (g *guard) once(r *http.Request) (*http.Response, error) {
	g.mu.Lock()
	g.total++
	over := g.total > maxCalls
	if over {
		g.why = "the suite's own limit of requests is used up"
	}
	g.mu.Unlock()
	if over {
		return nil, fmt.Errorf("more than %d requests to one provider", maxCalls)
	}
	resp, err := g.next.RoundTrip(r)
	if err != nil {
		return resp, err
	}
	if resp.StatusCode < 400 {
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
			body := resp.Body
			resp.Body = struct {
				io.Reader
				io.Closer
			}{io.TeeReader(body, g), body}
		}
		return resp, nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	g.mu.Lock()
	g.why = fmt.Sprintf("HTTP %d %s", resp.StatusCode, raw)
	g.mu.Unlock()
	return resp, nil
}
