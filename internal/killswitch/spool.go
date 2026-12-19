package killswitch

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NagaRameshKB/surya/internal/audit"
)

type spooled struct {
	ctx context.Context // carries the principal; never cancelled
	ev  audit.Event
}

// spool retries kill-switch audit events that could not be appended when the halt was
// issued. With a durable store (spooldurable.go) the event goes to JetStream, survives a pod
// restart and is drained by any controller. The in-memory queue is the last resort, for when
// JetStream refuses too; it retries both the ledger and the durable store, and a restart
// before either recovers loses the record, which is logged at error level (the halt itself is
// durable in NATS).
type spool struct {
	au      Auditor
	log     *slog.Logger
	dur     *durable // nil: memory only
	mu      sync.Mutex
	q       []spooled
	stop    chan struct{}
	once    sync.Once
	wake    chan struct{}
	dropped atomic.Int64 // durable messages that did not open
}

const spoolMax = 4096

func newSpool(au Auditor, log *slog.Logger, dur *durable) *spool {
	s := &spool{au: au, log: log, dur: dur, stop: make(chan struct{}), wake: make(chan struct{}, 1)}
	go s.loop()
	return s
}

func (s *spool) add(ctx context.Context, ev audit.Event) {
	if s.dur != nil {
		err := s.dur.publish(ctx, ev)
		if err == nil {
			return
		}
		s.log.Error("kill-switch audit spool: durable store refused; holding in memory", "type", ev.Type, "err", err.Error())
	}
	s.mu.Lock()
	if len(s.q) >= spoolMax {
		s.log.Error("kill-switch audit spool full; dropping oldest", "type", s.q[0].ev.Type)
		s.q = s.q[1:]
	}
	s.q = append(s.q, spooled{ctx, ev})
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// pending returns how many events wait in memory (not in the durable store).
func (s *spool) pending() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.q)
}

func (s *spool) loop() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
		case <-s.wake:
			select { // give the ledger a moment before the first retry
			case <-s.stop:
				return
			case <-time.After(200 * time.Millisecond):
			}
		}
		s.flush()
	}
}

// flush moves in-memory events to the ledger, or failing that to the durable store.
func (s *spool) flush() {
	for {
		s.mu.Lock()
		if len(s.q) == 0 {
			s.mu.Unlock()
			return
		}
		it := s.q[0]
		s.mu.Unlock()
		ctx, cancel := context.WithTimeout(it.ctx, 2*time.Second)
		err := s.recordOnce(ctx, it.ev)
		cancel()
		if err != nil && s.dur != nil {
			err = s.dur.publish(it.ctx, it.ev)
		}
		if err != nil {
			return
		}
		s.mu.Lock()
		s.q = s.q[1:]
		s.mu.Unlock()
	}
}

func (s *spool) close() { s.once.Do(func() { close(s.stop) }) }
