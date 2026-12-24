//go:build compat

package compat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

func question(q string) map[string]any {
	return map[string]any{"messages": []message{says("user", q)}}
}

func (l *llmTarget) spent() (micro int64, err error) {
	err = l.db.Admin.QueryRow(context.Background(), `SELECT coalesce(sum(spent_micro_usd), 0) FROM surya.llm_budgets
		WHERE tenant_id = $1`, l.tid).Scan(&micro)
	return micro, err
}

func answered(a answer) error {
	switch {
	case a.text() == "":
		return fmt.Errorf("no text in the answer (finish reason %q)", a.finish)
	case a.finish != "stop":
		return fmt.Errorf("finish reason %q, not stop", a.finish)
	case a.usage.In <= 0 || a.usage.Out <= 0:
		return errors.New("no token usage")
	}
	return nil
}

func (l *llmTarget) completion() error {
	before, err := l.spent()
	if err != nil {
		return err
	}
	a, err := l.ask(modelName, false, question("Name one colour of the rainbow."))
	if err != nil {
		return err
	}
	if err := answered(a); err != nil {
		return err
	}
	after, err := l.spent()
	if err != nil {
		return err
	}
	if l.p.Model.OutPerMTok > 0 && after <= before {
		return errors.New("the budget ledger was not charged")
	}
	return nil
}

// streaming asks for about a hundred tokens: a provider may send a short answer in one chunk.
func (l *llmTarget) streaming() error {
	a, err := l.ask(modelName, true, question("Count from one to forty in words, separated by commas."))
	if err != nil {
		return err
	}
	if !a.done {
		return errors.New("the stream did not end with [DONE]")
	}
	if a.chunks < 2 {
		return fmt.Errorf("the text came in %d chunk; the provider sent %d stream events", a.chunks, l.guard.events())
	}
	return answered(a)
}

var restartTool = []any{map[string]any{"type": "function", "function": map[string]any{
	"name": "restart_service", "description": "Restarts one service.", "parameters": restartSchema,
}}}

const restartAsk = "The service checkout is stuck. Call the restart_service tool for it, then tell me in one sentence what happened."

// call is one tool call of the model with its parsed argument.
type call struct {
	toolCall
	service string
}

// wantCalls asks for a tool call and returns the conversation so far with the model's calls. A
// model may make several calls in one turn (the API's parallel tool calls); each has to be
// complete and to have its own id, so a call that SURYA repeated is not mistaken for two.
func (l *llmTarget) wantCalls(stream bool) ([]message, []call, error) {
	msgs := []message{says("user", restartAsk)}
	req := map[string]any{"messages": msgs, "tools": restartTool, "tool_choice": "auto"}
	if !l.p.Auto {
		req["tool_choice"] = map[string]any{"type": "function", "function": map[string]any{"name": "restart_service"}}
	}
	a, err := l.ask(modelName, stream, req)
	if err != nil {
		return nil, nil, err
	}
	if len(a.ToolCalls) == 0 {
		return nil, nil, errors.New("no tool call")
	}
	var calls []call
	ids := map[string]bool{}
	for _, c := range a.ToolCalls {
		var in struct {
			Service string `json:"service"`
		}
		if err := json.Unmarshal([]byte(c.Function.Arguments), &in); err != nil || in.Service == "" {
			return nil, nil, errors.New("the tool call has no valid arguments")
		}
		if c.ID == "" || c.Function.Name != "restart_service" {
			return nil, nil, errors.New("the tool call has no id or another name")
		}
		if ids[c.ID] {
			return nil, nil, errors.New("two tool calls have the same id")
		}
		ids[c.ID] = true
		calls = append(calls, call{c, in.Service})
	}
	return append(msgs, a.message), calls, nil
}

// finish returns the result of every call to the model, which has to answer in text.
func (l *llmTarget) finish(stream bool, msgs []message, calls []call, results []string) error {
	for i, c := range calls {
		r := says("tool", results[i])
		r.ToolCallID = c.ID
		msgs = append(msgs, r)
	}
	a, err := l.ask(modelName, stream, map[string]any{"messages": msgs, "tools": restartTool, "tool_choice": "auto"})
	if err != nil {
		return fmt.Errorf("after the tool result: %w", err)
	}
	if err := answered(a); err != nil {
		return fmt.Errorf("after the tool result: %w", err)
	}
	return nil
}

func (l *llmTarget) tools() error {
	for _, stream := range []bool{false, true} {
		msgs, calls, err := l.wantCalls(stream)
		if err == nil {
			err = l.finish(stream, msgs, calls, slices.Repeat([]string{`{"status":"restarted","healthy":true}`}, len(calls)))
		}
		if err != nil {
			return fmt.Errorf("stream %v: %w", stream, err)
		}
	}
	return nil
}

func (l *llmTarget) failover() error {
	a, err := l.ask("auto", false, question("Name one planet."))
	if err != nil {
		return err
	}
	if a.served != modelName {
		return fmt.Errorf("served by %q", a.served)
	}
	var n int
	if err := l.db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.audit_records WHERE tenant_id = $1
		AND event_type = 'llm.complete' AND (payload::jsonb->>'failovers')::int = 1`, l.tid).Scan(&n); err != nil {
		return err
	}
	if n != 1 {
		return errors.New("the dead model was not tried first")
	}
	return answered(a)
}

func (l *llmTarget) caching() error {
	q := question("Name one ocean.")
	first, err := l.ask(modelName, false, q)
	if err != nil {
		return err
	}
	before := l.guard.calls()
	again, err := l.ask(modelName, false, q)
	if err != nil {
		return err
	}
	if again.cache != "hit" || l.guard.calls() != before {
		return fmt.Errorf("the repeated question was not answered from the cache (%q)", again.cache)
	}
	if again.text() != first.text() {
		return errors.New("the cached answer differs from the first")
	}
	return nil
}

// hitl is the whole story: the model asks for a write tool, a person approves each call, it runs once
// and the model finishes from its result.
func (l *llmTarget) hitl() error {
	msgs, calls, err := l.wantCalls(false)
	if err != nil {
		return err
	}
	ops := mcpClient{s: l.stack, url: l.agent, server: "compat-ops"}
	var results []string
	for _, c := range calls {
		done, err := ops.gated(c.Function.Name, map[string]any{"service": c.service}, l.ops.restarts)
		if err != nil {
			return err
		}
		results = append(results, string(done.Result.Content))
	}
	return l.finish(false, msgs, calls, results)
}
