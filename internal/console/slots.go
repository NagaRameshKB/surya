package console

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Live-stream slots shared by every replica (docs/design/horizontal-scale.md, section 5). A
// user's limit is counted across replicas: each stream holds one key of a NATS KV bucket,
// taken with an atomic create and renewed while the stream lives; a crashed replica's slots
// expire with the bucket's TTL.
const (
	BucketStreams  = "surya_console_streams"
	slotLabel      = "surya console stream slot v1"
	DefaultSlotTTL = 60 * time.Second
)

// SlotLease is one held stream slot.
type SlotLease interface {
	Lost() <-chan struct{} // closed when the slot could not be renewed: end the stream
	Release()
}

// Slots hands out stream slots for a principal, at most limit at a time.
type Slots interface {
	Acquire(ctx context.Context, p tenancy.Principal, limit int) (SlotLease, error)
}

// NATSSlots keeps slots in a NATS KV bucket. The key names the tenant and environment
// (invariant 2) and an HMAC of the user, so user identifiers never appear in NATS.
type NATSSlots struct {
	kv  jetstream.KeyValue
	key []byte
	ttl time.Duration
}

// NewNATSSlots creates or opens the bucket. secret (the KEK) keys the user HMAC; ttl is how
// long an unrenewed slot lives (0: DefaultSlotTTL); renewals happen every ttl/3.
func NewNATSSlots(ctx context.Context, nc *nats.Conn, secret []byte, replicas int, ttl time.Duration) (*NATSSlots, error) {
	if len(secret) != 32 {
		return nil, errors.New("console: slot key must be 32 bytes")
	}
	if ttl <= 0 {
		ttl = DefaultSlotTTL
	}
	if replicas < 1 {
		replicas = 1
	}
	k, err := hkdf.Key(sha256.New, secret, nil, slotLabel, 32)
	if err != nil {
		return nil, err
	}
	js, err := jetstream.New(nc)
	if err != nil {
		return nil, err
	}
	kv, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket: BucketStreams, TTL: ttl, History: 1, Replicas: replicas, Storage: jetstream.MemoryStorage,
	})
	if err != nil {
		return nil, fmt.Errorf("console: stream slots: %w", err)
	}
	return &NATSSlots{kv: kv, key: k, ttl: ttl}, nil
}

func (n *NATSSlots) prefix(p tenancy.Principal) string {
	m := hmac.New(sha256.New, n.key)
	m.Write([]byte(p.Issuer + "\x00" + p.Subject))
	return p.TenantID + "." + p.EnvironmentID + "." + hex.EncodeToString(m.Sum(nil))[:32] + "."
}

// Acquire takes the first free slot. All taken: ErrBusy. A NATS failure is returned as is
// (503): the stream is refused, never let through uncounted.
func (n *NATSSlots) Acquire(ctx context.Context, p tenancy.Principal, limit int) (SlotLease, error) {
	var b [12]byte
	_, _ = rand.Read(b[:])
	holder := []byte(hex.EncodeToString(b[:]))
	prefix := n.prefix(p)
	for i := range limit {
		key := prefix + strconv.Itoa(i)
		rev, err := n.kv.Create(ctx, key, holder)
		if errors.Is(err, jetstream.ErrKeyExists) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("console: stream slot: %w", err)
		}
		// Renewals outlive the request that acquired the slot, until Release.
		rctx, stop := context.WithCancel(context.WithoutCancel(ctx))
		l := &natsLease{kv: n.kv, key: key, holder: holder, rev: rev, lost: make(chan struct{}), stop: stop}
		go l.renew(rctx, n.ttl/3)
		return l, nil
	}
	return nil, ErrBusy
}

type natsLease struct {
	kv     jetstream.KeyValue
	key    string
	holder []byte
	mu     sync.Mutex
	rev    uint64
	lost   chan struct{}
	stop   context.CancelFunc
	once   sync.Once
}

func (l *natsLease) Lost() <-chan struct{} { return l.lost }

func (l *natsLease) renew(rctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-rctx.Done():
			return
		case <-t.C:
		}
		ctx, cancel := context.WithTimeout(rctx, every)
		l.mu.Lock()
		rev, err := l.kv.Update(ctx, l.key, l.holder, l.rev)
		if err == nil {
			l.rev = rev
		}
		l.mu.Unlock()
		cancel()
		if err != nil {
			if rctx.Err() == nil { // not a renewal cut short by Release
				close(l.lost)
			}
			return
		}
	}
}

// Release frees the slot (only if this lease still holds it).
func (l *natsLease) Release() {
	l.once.Do(func() {
		l.stop()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		l.mu.Lock()
		rev := l.rev
		l.mu.Unlock()
		_ = l.kv.Delete(ctx, l.key, jetstream.LastRevision(rev))
	})
}

// localSlots counts streams in this process only: for a single process and tests. agentgw
// always uses NATSSlots.
type localSlots struct {
	mu      sync.Mutex
	streams map[string]int
}

type localLease struct {
	release func()
	once    sync.Once
}

func (l *localLease) Lost() <-chan struct{} { return nil }
func (l *localLease) Release()              { l.once.Do(l.release) }

func (s *localSlots) Acquire(_ context.Context, p tenancy.Principal, limit int) (SlotLease, error) {
	key := p.TenantID + "\x00" + p.EnvironmentID + "\x00" + p.Issuer + "\x00" + p.Subject
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streams == nil {
		s.streams = map[string]int{}
	}
	if s.streams[key] >= limit {
		return nil, ErrBusy
	}
	s.streams[key]++
	return &localLease{release: func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.streams[key]--; s.streams[key] <= 0 {
			delete(s.streams, key)
		}
	}}, nil
}
