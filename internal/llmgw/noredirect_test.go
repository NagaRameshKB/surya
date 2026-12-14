package llmgw

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// Provider adapters never follow a redirect, so the API key cannot be replayed to another
// host (provider redirect advisory, L4).
func TestProvidersNeverFollowRedirects(t *testing.T) {
	var leaked atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked.Add(1) }))
	t.Cleanup(elsewhere.Close)
	moved := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(moved.Close)
	req := Request{Model: "m", MaxTokens: 8, Messages: []Message{{Role: RoleUser, Content: "q"}}}
	oa := NewOpenAICompat(moved.URL+"/v1", "key-test")
	oa.HTTP = moved.Client() // a caller-supplied client that follows redirects by default
	for name, p := range map[string]interface {
		Complete(context.Context, Request) (Response, error)
	}{"anthropic": NewAnthropic(moved.URL, "key-test", "", moved.Client()), "openai_compatible": oa} {
		if _, err := p.Complete(context.Background(), req); err == nil {
			t.Errorf("%s: a redirect was treated as an answer", name)
		}
	}
	if leaked.Load() != 0 {
		t.Fatalf("redirect followed %d times", leaked.Load())
	}
}
