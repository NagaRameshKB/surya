package llmgw

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/llmgw/cache"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// cacheEntry derives the partitioned cache keys. Tainted requests are never cached or served
// from cache, so poisoned content cannot be replayed to other callers. Requests that offer
// tools or carry tool calls are not cached either: their answers are steps of an agent loop.
func (g *Gateway) cacheEntry(ctx context.Context, pr tenancy.Principal, p prepared) (cache.Entry, bool) {
	if g.Cache == nil || p.tainted || len(p.tools) > 0 || hasToolCalls(p.msgs) {
		return cache.Entry{}, false
	}
	part, err := cache.Partition(g.CacheSecret, pr, g.Scope)
	if err != nil {
		g.log().Warn("cache partition unavailable", "err", err.Error())
		return cache.Entry{}, false
	}
	// A semantic hit matches on the context digest, so it binds everything the exact key
	// binds except the wording of the last turn: the agent prompt, quarantine and max_tokens
	// included, or an answer made under one agent's prompt could reach another caller.
	ctxt, err := json.Marshal(struct {
		Model     string    `json:"model"`
		MaxTokens int       `json:"max_tokens"`
		History   []Message `json:"history"`
		Quar      bool      `json:"quarantined"`
		Prompt    string    `json:"prompt_sha256"`
	}{p.model, p.maxTokens, p.msgs[:len(p.msgs)-1], p.quar, p.promptSHA})
	if err != nil {
		return cache.Entry{}, false
	}
	e := cache.Entry{
		Partition: part, Key: cache.Derive(part, "entry", p.canonical), ModelAlias: p.model,
		ContextDigest: cache.Derive(part, "context", ctxt),
	}
	if last := p.msgs[len(p.msgs)-1]; g.Embedder != nil && last.Role == RoleUser {
		if v, err := g.Embedder.Embed(ctx, last.Content); err == nil {
			e.Embedding = v
		}
	}
	return e, true
}

// lookup serves a hit. Errors from the cache are a miss (safe path); an audit failure is not.
func (g *Gateway) lookup(ctx context.Context, e cache.Entry, p prepared, emit func(Chunk) error) (Result, bool, error) {
	raw, hit, err := g.Cache.Get(ctx, e)
	if err != nil {
		if !errors.Is(err, cache.ErrMiss) {
			g.log().Warn("cache lookup failed", "err", err.Error())
		}
		return Result{}, false, nil
	}
	var resp Response
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Result{}, false, nil
	}
	if err := g.Audit.Record(ctx, audit.Event{Type: "llm.cache_hit", Payload: map[string]any{
		"request_digest": p.digest, "requested_model": p.model, "served_model": resp.Model,
		"semantic": hit.Semantic, "similarity": hit.Similarity,
	}}); err != nil {
		return Result{}, true, errors.Join(ErrUnavailable, err)
	}
	if emit != nil && resp.Content != "" {
		if err := emit(Chunk{Delta: resp.Content}); err != nil {
			return Result{}, true, err
		}
	}
	return Result{Response: resp, Served: "cache", CacheHit: true, Semantic: hit.Semantic}, true, nil
}

func hasToolCalls(msgs []Message) bool {
	for _, m := range msgs {
		if len(m.ToolCalls) > 0 {
			return true
		}
	}
	return false
}
