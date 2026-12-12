package governor

import (
	"log/slog"
	"strings"
	"sync"

	"github.com/nats-io/nats.go"
	"google.golang.org/protobuf/proto"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
)

// SubjectPrefix is the telemetry subject root: surya.telemetry.<tenant>.<env> (invariant 2).
const SubjectPrefix = "surya.telemetry."

// Subject returns the telemetry subject for an event's scope.
func Subject(ev *suryav1.TelemetryEvent) string {
	return SubjectPrefix + ev.GetTenantId() + "." + ev.GetEnvironmentId()
}

// Bus shares events between replicas. Each process admits its own events locally and
// publishes them; it observes everyone else's. Suspensions found while observing are passed
// to OnSuspend (wired to the kill-switch controller where one runs).
type Bus struct {
	G         *Governor
	Source    string
	OnSuspend func(ev *suryav1.TelemetryEvent, v Verdict)
	Log       *slog.Logger

	nc   *nats.Conn
	sub  *nats.Subscription
	once sync.Once
}

// Attach subscribes to all telemetry. The governor is healthy only while the subscription is.
func (b *Bus) Attach(nc *nats.Conn) error {
	if b.Log == nil {
		b.Log = slog.Default()
	}
	b.nc = nc
	sub, err := nc.Subscribe(SubjectPrefix+">", b.receive)
	if err != nil {
		return err
	}
	if err := nc.Flush(); err != nil {
		_ = sub.Unsubscribe()
		return err
	}
	b.sub = sub
	nc.SetDisconnectErrHandler(func(*nats.Conn, error) { b.G.SetHealthy(false) })
	nc.SetReconnectHandler(func(*nats.Conn) { b.G.SetHealthy(true) })
	b.G.SetHealthy(true)
	return nil
}

// Close unsubscribes; the governor becomes unhealthy (deny).
func (b *Bus) Close() {
	b.once.Do(func() {
		if b.sub != nil {
			_ = b.sub.Unsubscribe()
		}
		b.G.SetHealthy(false)
	})
}

func (b *Bus) receive(m *nats.Msg) {
	var ev suryav1.TelemetryEvent
	if proto.Unmarshal(m.Data, &ev) != nil || ev.GetSource() == b.Source {
		return
	}
	if m.Subject != Subject(&ev) || strings.Count(m.Subject, ".") != 3 {
		b.Log.Warn("telemetry event on a subject that does not match its scope; dropped", "subject", m.Subject)
		return
	}
	if v := b.G.Observe(&ev); v.Action == suspend && b.OnSuspend != nil {
		b.OnSuspend(&ev, v)
	}
}

// Admit decides a local event and, if allowed, shares it. A suspension is also passed to
// OnSuspend so the run is halted platform-wide, not only refused here.
func (b *Bus) Admit(ev *suryav1.TelemetryEvent) Verdict {
	ev.Source = b.Source
	if ev.GetAtUnixMs() == 0 {
		ev.AtUnixMs = b.G.now().UnixMilli()
	}
	v := b.G.Admit(ev)
	if v.Allowed() {
		b.publish(ev)
	} else if v.Action == suspend && b.OnSuspend != nil {
		b.OnSuspend(ev, v)
	}
	return v
}

// Report records and shares an event that has already happened (e.g. an LLM call's cost).
func (b *Bus) Report(ev *suryav1.TelemetryEvent) {
	ev.Source = b.Source
	if ev.GetAtUnixMs() == 0 {
		ev.AtUnixMs = b.G.now().UnixMilli()
	}
	b.G.Observe(ev)
	b.publish(ev)
}

func (b *Bus) publish(ev *suryav1.TelemetryEvent) {
	raw, err := proto.Marshal(ev)
	if err == nil {
		err = b.nc.Publish(Subject(ev), raw)
	}
	if err != nil {
		b.Log.Error("telemetry publish failed", "err", err.Error())
	}
}
