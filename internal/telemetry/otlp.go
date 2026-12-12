package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
)

// OTLP exports TraceEvents as OpenTelemetry GenAI spans over OTLP/HTTP with JSON encoding
// (`POST <endpoint>/v1/traces`). It never blocks a run: events go through a bounded queue,
// and a full queue or a failed POST drops the batch and counts it.
type OTLP struct {
	Endpoint string // e.g. http://otel-collector:4318
	Service  string
	Client   *http.Client
	Batch    int
	Every    time.Duration

	queue   chan *suryav1.TraceEvent
	sent    atomic.Int64
	dropped atomic.Int64
}

// NewOTLP returns an exporter with a queue of size n; call Run to start delivery.
func NewOTLP(endpoint, service string, client *http.Client, n int) *OTLP {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &OTLP{
		Endpoint: endpoint, Service: service, Client: client, Batch: 64, Every: time.Second,
		queue: make(chan *suryav1.TraceEvent, n),
	}
}

// Export enqueues ev or drops it when the queue is full.
func (o *OTLP) Export(ev *suryav1.TraceEvent) {
	select {
	case o.queue <- ev:
	default:
		o.dropped.Add(1)
	}
}

// Counts reports exported and dropped spans.
func (o *OTLP) Counts() (sent, dropped int64) { return o.sent.Load(), o.dropped.Load() }

// Run delivers batches until ctx ends, then flushes what is queued.
func (o *OTLP) Run(ctx context.Context) {
	t := time.NewTicker(o.Every)
	defer t.Stop()
	var batch []*suryav1.TraceEvent
	flush := func(c context.Context) {
		if len(batch) == 0 {
			return
		}
		if err := o.post(c, batch); err != nil {
			o.dropped.Add(int64(len(batch)))
		} else {
			o.sent.Add(int64(len(batch)))
		}
		batch = batch[:0]
	}
	for {
		select {
		case ev := <-o.queue:
			if batch = append(batch, ev); len(batch) >= o.Batch {
				flush(ctx)
			}
		case <-t.C:
			flush(ctx)
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			for len(o.queue) > 0 {
				batch = append(batch, <-o.queue)
			}
			flush(fctx)
			cancel()
			return
		}
	}
}

func (o *OTLP) post(ctx context.Context, evs []*suryav1.TraceEvent) error {
	body, err := json.Marshal(Spans(o.Service, evs))
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.Endpoint+"/v1/traces", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := o.Client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("telemetry: collector returned %d", resp.StatusCode)
	}
	return nil
}

type attr struct {
	Key   string         `json:"key"`
	Value map[string]any `json:"value"`
}

func str(k, v string) attr { return attr{k, map[string]any{"stringValue": v}} }

// Spans builds an OTLP/JSON ExportTraceServiceRequest. Attribute names follow the OTel GenAI
// semantic conventions (gen_ai.*) plus surya.* for the decision fields.
func Spans(service string, evs []*suryav1.TraceEvent) map[string]any {
	spans := make([]map[string]any, 0, len(evs))
	for _, ev := range evs {
		ts := strconv.FormatInt(ev.GetOccurredAt().AsTime().UnixNano(), 10)
		checks, _ := json.Marshal(checksOf(ev))
		opts, _ := json.Marshal(ev.GetConsideredOptions())
		spans = append(spans, map[string]any{
			"traceId": ev.GetTraceId(), "spanId": ev.GetSpanId(), "kind": 1,
			"name": ev.GetDecisionKind() + " " + ev.GetAgent(), "startTimeUnixNano": ts, "endTimeUnixNano": ts,
			"attributes": []attr{
				str("gen_ai.operation.name", "invoke_agent"), str("gen_ai.agent.name", ev.GetAgent()),
				str("surya.run_id", ev.GetRunId()), str("surya.tenant_id", ev.GetScope().GetTenantId()),
				str("surya.environment_id", ev.GetScope().GetEnvironmentId()),
				str("surya.decision_kind", ev.GetDecisionKind()),
				str("surya.reasoning_summary", ev.GetReasoningSummary()),
				str("surya.considered_options", string(opts)), str("surya.selected_action", ev.GetSelectedAction()),
				{"surya.confidence", map[string]any{"doubleValue": ev.GetConfidence()}},
				str("surya.policy_checks", string(checks)), str("surya.input_trust", ev.GetInputTrust().String()),
			},
		})
	}
	return map[string]any{"resourceSpans": []any{map[string]any{
		"resource":   map[string]any{"attributes": []attr{str("service.name", service)}},
		"scopeSpans": []any{map[string]any{"scope": map[string]any{"name": "surya"}, "spans": spans}},
	}}}
}
