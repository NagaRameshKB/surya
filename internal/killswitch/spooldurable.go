package killswitch

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// The durable halt-audit spool (docs/design/horizontal-scale.md, section 7): kill-switch audit
// events the ledger refused are published, sealed, to a JetStream work queue that survives any
// pod, and every controller drains it into the ledger exactly once (audit RecordOnce).
const (
	StreamSpool    = "SURYA_HALT_AUDIT"
	SubjectSpool   = "surya.halt.audit."
	ConsumerSpool  = "halt-audit-drain"
	spoolLabel     = "surya halt audit spool v1"
	spoolMaxAge    = 30 * 24 * time.Hour
	spoolMaxMsgs   = 100_000
	spoolAckWait   = 30 * time.Second
	spoolMaxRetry  = time.Minute
	publishTimeout = 500 * time.Millisecond
)

// OnceAuditor appends an event unless its payload event_id is already in the ledger
// (audit.Recorder). Without it the drain falls back to Record, which may duplicate a record
// whose first append committed but timed out.
type OnceAuditor interface {
	RecordOnce(ctx context.Context, ev audit.Event) error
}

// spooledEvent is the sealed message body: the event and the principal it is recorded for.
type spooledEvent struct {
	Issuer      string         `json:"iss"`
	Subject     string         `json:"sub"`
	TenantID    string         `json:"tenant"`
	EnvID       string         `json:"env"`
	EnvKind     string         `json:"kind"`
	Type        string         `json:"type"`
	TenantLevel bool           `json:"tenant_level,omitempty"`
	SystemActor string         `json:"system_actor,omitempty"`
	Payload     map[string]any `json:"payload"`
}

type durable struct {
	js   jetstream.JetStream
	aead cipher.AEAD
}

func newDurable(ctx context.Context, nc *nats.Conn, key []byte, replicas int) (*durable, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("%w: spool key must be 32 bytes", ErrBadRequest)
	}
	k, err := hkdf.Key(sha256.New, key, nil, spoolLabel, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	js, err := jetstream.New(nc)
	if err != nil {
		return nil, err
	}
	_, err = js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name: StreamSpool, Subjects: []string{SubjectSpool + ">"}, Retention: jetstream.WorkQueuePolicy,
		Storage: jetstream.FileStorage, Replicas: replicas, MaxAge: spoolMaxAge, MaxMsgs: spoolMaxMsgs,
		Discard: jetstream.DiscardNew, Duplicates: 2 * time.Minute,
	})
	if err != nil {
		return nil, fmt.Errorf("killswitch: audit spool stream: %w", err)
	}
	return &durable{js: js, aead: aead}, nil
}

// spoolSubject keeps the tenant and environment in the subject (invariant 2).
func spoolSubject(p tenancy.Principal, ev audit.Event) string {
	env := p.EnvironmentID
	if ev.TenantLevel || env == "" {
		env = "_"
	}
	return SubjectSpool + p.TenantID + "." + env
}

func (d *durable) aad(subject, id string) []byte { return []byte(subject + "\x00" + id) }

// publish seals ev and stores it in the stream; the event id deduplicates retries.
func (d *durable) publish(ctx context.Context, ev audit.Event) error {
	p, err := tenancy.From(ctx)
	if err != nil {
		return err
	}
	id, _ := ev.Payload[audit.EventIDKey].(string)
	body, err := json.Marshal(spooledEvent{
		Issuer: p.Issuer, Subject: p.Subject, TenantID: p.TenantID, EnvID: p.EnvironmentID, EnvKind: p.EnvKind,
		Type: ev.Type, TenantLevel: ev.TenantLevel, SystemActor: ev.SystemActor, Payload: ev.Payload,
	})
	if err != nil {
		return err
	}
	subject := spoolSubject(p, ev)
	nonce := make([]byte, d.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	msg := nats.NewMsg(subject)
	msg.Data = d.aead.Seal(nonce, nonce, body, d.aad(subject, id))
	msg.Header.Set(jetstream.MsgIDHeader, id)
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), publishTimeout)
	defer cancel()
	_, err = d.js.PublishMsg(pctx, msg)
	return err
}

var errSpoolForged = errors.New("killswitch: spooled audit message does not open")

// open checks and decodes one message into a principal context and its event.
func (d *durable) open(m jetstream.Msg) (context.Context, audit.Event, error) {
	id := m.Headers().Get(jetstream.MsgIDHeader)
	n := d.aead.NonceSize()
	data := m.Data()
	if id == "" || len(data) < n+d.aead.Overhead() {
		return nil, audit.Event{}, errSpoolForged
	}
	body, err := d.aead.Open(nil, data[:n], data[n:], d.aad(m.Subject(), id))
	if err != nil {
		return nil, audit.Event{}, errSpoolForged
	}
	var se spooledEvent
	if err := json.Unmarshal(body, &se); err != nil || se.Payload[audit.EventIDKey] != id {
		return nil, audit.Event{}, errSpoolForged
	}
	ctx := tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: se.Issuer, Subject: se.Subject, TenantID: se.TenantID, EnvironmentID: se.EnvID, EnvKind: se.EnvKind,
	})
	return ctx, audit.Event{Type: se.Type, TenantLevel: se.TenantLevel, SystemActor: se.SystemActor, Payload: se.Payload}, nil
}

// drain consumes the stream until ctx ends: each message is written to the ledger once, then
// acknowledged; a ledger failure retries it later with back-off; a message that does not open
// (not written by a controller with the KEK) is dropped and logged.
func (s *spool) drain(ctx context.Context) error {
	cons, err := s.dur.js.CreateOrUpdateConsumer(ctx, StreamSpool, jetstream.ConsumerConfig{
		Durable: ConsumerSpool, AckPolicy: jetstream.AckExplicitPolicy, AckWait: spoolAckWait,
		MaxDeliver: -1, MaxAckPending: 64,
	})
	if err != nil {
		return fmt.Errorf("killswitch: audit spool consumer: %w", err)
	}
	cc, err := cons.Consume(func(m jetstream.Msg) { s.handle(m) })
	if err != nil {
		return fmt.Errorf("killswitch: audit spool consume: %w", err)
	}
	go func() {
		select {
		case <-ctx.Done():
		case <-s.stop:
		}
		cc.Stop()
	}()
	return nil
}

func (s *spool) handle(m jetstream.Msg) {
	ctx, ev, err := s.dur.open(m)
	if err != nil {
		s.log.Error("kill-switch audit spool: dropping a message that does not open", "subject", m.Subject())
		s.dropped.Add(1)
		_ = m.Term()
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	err = s.recordOnce(rctx, ev)
	cancel()
	if err != nil {
		delay := spoolMaxRetry
		if md, e := m.Metadata(); e == nil && md.NumDelivered < uint64(spoolMaxRetry/time.Second) {
			delay = time.Duration(md.NumDelivered) * time.Second // bounded above
		}
		_ = m.NakWithDelay(delay)
		return
	}
	_ = m.Ack()
}

func (s *spool) recordOnce(ctx context.Context, ev audit.Event) error {
	if o, ok := s.au.(OnceAuditor); ok {
		return o.RecordOnce(ctx, ev)
	}
	return s.au.Record(ctx, ev)
}
