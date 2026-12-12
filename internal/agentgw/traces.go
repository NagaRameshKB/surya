package agentgw

import (
	"context"
	"net/http"
	"time"

	"github.com/NagaRameshKB/surya/internal/telemetry"
)

// buildTraces returns the decision-trace recorder (always) and, when otel is configured, an
// OTLP exporter delivering in the background until ctx ends.
func buildTraces(ctx context.Context, cfg Config, d Deps) (*telemetry.Recorder, *telemetry.OTLP) {
	r := &telemetry.Recorder{DB: d.DB}
	o := cfg.OTel
	if o == nil {
		return r, nil
	}
	service, queue := o.Service, o.Queue
	if service == "" {
		service = "surya-agentgw"
	}
	if queue == 0 {
		queue = 4096
	}
	exp := telemetry.NewOTLP(o.Endpoint, service, &http.Client{Timeout: 5 * time.Second}, queue)
	r.Export = exp
	go exp.Run(ctx)
	return r, exp
}
