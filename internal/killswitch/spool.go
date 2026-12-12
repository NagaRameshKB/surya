package killswitch

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/NagaRameshKB/surya/internal/audit"
)

type spooled struct {
	ctx context.Context // carries the principal; never cancelled
	ev  audit.Event
}

// spool retries kill-switch audit events that could not be appended when the halt was
// issued. It is in memory: a controller restart before the ledger recovers loses the record,
// which is logged at error level (the halt itself is durable in NATS).
type spool struct {
	au   Auditor
	log  *slog.Logger
	mu   sync.Mutex
	q    []spooled
	stop chan struct{}
	once sync.Once
	wake chan struct{}
}

const spoolMax = 4096

func newSpool(au Auditor, log *slog.Logger) *spool {
	s := &spool{au: au, log: log, stop: make(chan struct{}), wake: make(chan struct{}, 1)}
	go s.loop()
	return s
}

func (s *spool) add(ctx context.Context, ev audit.Event) {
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

// pending returns how many events wait for the ledger.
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
		err := s.au.Record(ctx, it.ev)
		cancel()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.q = s.q[1:]
		s.mu.Unlock()
	}
}

func (s *spool) close() { s.once.Do(func() { close(s.stop) }) }
