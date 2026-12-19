package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"strings"
)

// Dims is the embedding size the gateway's semantic cache expects (internal/llmgw/cache).
const Dims = 384

type chatRequest struct {
	Model    string `json:"model"`
	Messages []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	} `json:"messages"`
	Stream bool       `json:"stream"`
	Tools  []wireTool `json:"tools"`
}

// llmHandler is the mock model: scripted replies for the orchestrator's prompts
// (internal/orchestrator/cove.go) and the quarantine extractor, so a run behaves the same
// every time.
func llmHandler(log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		var req chatRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil || len(req.Messages) == 0 {
			http.Error(w, `{"error":{"message":"bad request"}}`, http.StatusBadRequest)
			return
		}
		var user, all []string
		for _, m := range req.Messages {
			all = append(all, m.Content)
			if m.Role == "user" {
				user = append(user, m.Content)
			}
		}
		first := ""
		if len(user) > 0 {
			first = user[0]
		}
		if name, args := toolCall(req); name != "" {
			log.Info("chat", "model", req.Model, "kind", "tool_call", "tool", name, "stream", req.Stream)
			writeToolCall(w, req, name, args, len(strings.Join(all, ""))/4)
			return
		}
		out := reply(first, strings.Join(all, "\n"))
		log.Info("chat", "model", req.Model, "kind", kind(first), "stream", req.Stream)
		writeChat(w, req, out, len(strings.Join(all, ""))/4)
	})
	mux.HandleFunc("POST /v1/embeddings", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model string `json:"model"`
			Input string `json:"input"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, `{"error":{"message":"bad request"}}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": req.Model, "data": []map[string]any{{"index": 0, "embedding": embed(req.Input)}},
			"usage": map[string]int{"prompt_tokens": len(req.Input) / 4, "total_tokens": len(req.Input) / 4},
		})
	})
	return mux
}

func writeChat(w http.ResponseWriter, req chatRequest, out string, promptTokens int) {
	usage := map[string]int{"prompt_tokens": promptTokens, "completion_tokens": len(out)/4 + 1}
	stop := "stop"
	if !req.Stream {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": req.Model, "usage": usage,
			"choices": []map[string]any{{"index": 0, "message": map[string]string{"role": "assistant", "content": out}, "finish_reason": stop}},
		})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	for _, ev := range []map[string]any{
		{"model": req.Model, "choices": []map[string]any{{"index": 0, "delta": map[string]string{"role": "assistant", "content": out}}}},
		{"model": req.Model, "choices": []map[string]any{{"index": 0, "delta": map[string]string{}, "finish_reason": stop}}},
		{"model": req.Model, "choices": []map[string]any{}, "usage": usage},
	} {
		b, _ := json.Marshal(ev)
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
	}
	_, _ = io.WriteString(w, "data: [DONE]\n\n")
}

// writeToolCall answers with one native tool call.
func writeToolCall(w http.ResponseWriter, req chatRequest, name string, args map[string]any, promptTokens int) {
	usage := map[string]int{"prompt_tokens": promptTokens, "completion_tokens": 8}
	msg := toolCallJSON(name, args)
	evs := []map[string]any{{"model": req.Model, "usage": usage, "choices": []map[string]any{{"index": 0, "message": msg, "finish_reason": "tool_calls"}}}}
	if req.Stream {
		delta := map[string]any{"role": "assistant", "tool_calls": msg["tool_calls"]}
		delta["tool_calls"].([]map[string]any)[0]["index"] = 0
		evs = []map[string]any{
			{"model": req.Model, "choices": []map[string]any{{"index": 0, "delta": delta}}},
			{"model": req.Model, "choices": []map[string]any{{"index": 0, "delta": map[string]string{}, "finish_reason": "tool_calls"}}},
			{"model": req.Model, "choices": []map[string]any{}, "usage": usage},
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for _, ev := range evs {
			b, _ := json.Marshal(ev)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(evs[0])
}

var (
	serviceRE = regexp.MustCompile(`\b(checkout|payments|search|inventory)\b`)
	factRE    = regexp.MustCompile(`(?m)^\s*(?:-\s*)?([a-z][a-z0-9_]{0,30})\s*=\s*([^\s]{1,40})\s*$`)
)

// kind names which orchestrator prompt a request answers (for the log).
func kind(first string) string {
	switch {
	case strings.HasPrefix(first, "Extract the facts"):
		return "quarantine"
	case strings.Contains(first, "Available tools"):
		return "plan"
	case strings.HasPrefix(first, "Draft answer:"):
		return "questions"
	case strings.Contains(first, "Independent verification:"):
		return "revise"
	case strings.Contains(first, "Answer the task using only the tool results"):
		return "draft"
	}
	return "other"
}

// reply is the scripted answer. first is the first user turn (the orchestrator's instruction);
// all is every message, tool results included.
func reply(first, all string) string {
	switch kind(first) {
	case "quarantine":
		// Only key=value lines survive: an instruction hidden in the tool output is dropped,
		// which is what the quarantine step exists to show.
		b, _ := json.Marshal(map[string]any{"summary": "service health metrics", "facts": facts(all)})
		return string(b)
	case "plan":
		goal, _, _ := strings.Cut(strings.TrimPrefix(first, "Task:\n"), "\n\nAvailable tools")
		svc := service(goal)
		steps := []map[string]any{{"tool": "demo-ops/read_metrics", "arguments": map[string]any{"service": svc}}}
		g := strings.ToLower(goal)
		if strings.Contains(g, "restart") || strings.Contains(g, "fix") || strings.Contains(g, "slow") {
			steps = append(steps, map[string]any{"tool": "demo-ops/restart_service", "arguments": map[string]any{"service": svc}})
		}
		b, _ := json.Marshal(map[string]any{"steps": steps, "reasoning": map[string]any{
			"summary": "read " + svc + "'s metrics first; restart only if the task asks for a fix",
			"options": []string{"read metrics only"}, "confidence": 0.8,
		}})
		return string(b)
	case "questions":
		return `["What do the metrics report for the service?"]`
	case "revise":
		draft, _, _ := strings.Cut(first, "\n\nIndependent verification:")
		_, draft, _ = strings.Cut(draft, "Draft answer:\n")
		return strings.TrimSpace(draft)
	}
	f := facts(all)
	if len(f) == 0 {
		return "No metrics were available."
	}
	return "Metrics: " + strings.Join(f, ", ") + "."
}

func service(goal string) string {
	if m := serviceRE.FindString(strings.ToLower(goal)); m != "" {
		return m
	}
	return "checkout"
}

func facts(text string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range factRE.FindAllStringSubmatch(text, 20) {
		f := m[1] + "=" + m[2]
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

// embed is a deterministic unit vector derived from the text (equal text, equal vector).
func embed(text string) []float32 {
	v := make([]float32, Dims)
	var norm float64
	for i := 0; i < Dims; i += 8 {
		h := sha256.Sum256(fmt.Appendf(nil, "%d:%s", i, text))
		for j := 0; j < 8 && i+j < Dims; j++ {
			x := float64(binary.LittleEndian.Uint32(h[j*4:]))/math.MaxUint32*2 - 1 // in [-1, 1]
			v[i+j] = float32(x)
			norm += x * x
		}
	}
	for i := range v {
		v[i] = float32(float64(v[i]) / math.Sqrt(norm))
	}
	return v
}
