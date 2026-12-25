package httpapi

import (
	"fmt"
	"net/http"
	"time"

	"github.com/NagaRameshKB/surya/internal/llmgw"
)

func chunk(id string, created int64, model string, delta map[string]any, finish any) map[string]any {
	return map[string]any{
		"id": id, "object": "chat.completion.chunk", "created": created, "model": model,
		"choices": []any{map[string]any{"index": 0, "delta": delta, "finish_reason": finish}},
	}
}

// stream writes OpenAI-style server-sent events. Headers are committed on the first token,
// so any failure before it is still reported as a normal JSON error with a proper status.
func (h *chat) stream(w http.ResponseWriter, r *http.Request, req chatRequest, call llmgw.Call) {
	flusher, _ := w.(http.Flusher)
	id, created, model := newID(), time.Now().Unix(), req.Model
	if model == "" {
		model = "auto"
	}
	started := false
	begin := func() {
		if started {
			return
		}
		started = true
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
		sseEvent(w, chunk(id, created, model, map[string]any{"role": "assistant", "content": ""}, nil))
		_, _ = fmt.Fprint(w, "\n")
	}
	res, err := h.inv.Invoke(r.Context(), call, func(c llmgw.Chunk) error {
		begin()
		sseEvent(w, chunk(id, created, model, map[string]any{"content": c.Delta}, nil))
		_, err := fmt.Fprint(w, "\n")
		if flusher != nil {
			flusher.Flush()
		}
		return err
	})
	if err == nil {
		err = h.answered(r.Context(), res.Content)
	}
	h.endHalted(r.Context(), err)
	if err != nil && !started {
		h.fail(w, err)
		return
	}
	begin() // an empty completion still gets a well-formed stream
	if err != nil {
		_, body := errorFor(err)
		sseEvent(w, map[string]any{"error": body})
		_, _ = fmt.Fprint(w, "\n")
		return // no [DONE]: the client must treat the stream as failed
	}
	if len(res.ToolCalls) > 0 { // whole calls in one delta, after any text
		sseEvent(w, chunk(id, created, model, map[string]any{"tool_calls": wireCalls(res.ToolCalls, true)}, nil))
		_, _ = fmt.Fprint(w, "\n")
	}
	sseEvent(w, chunk(id, created, model, map[string]any{}, res.FinishReason))
	_, _ = fmt.Fprint(w, "\n")
	if req.StreamOptions != nil && req.StreamOptions.IncludeUsage {
		sseEvent(w, map[string]any{
			"id": id, "object": "chat.completion.chunk", "created": created,
			"model": model, "choices": []any{}, "usage": usage(res),
		})
		_, _ = fmt.Fprint(w, "\n")
	}
	_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	if flusher != nil {
		flusher.Flush()
	}
}
