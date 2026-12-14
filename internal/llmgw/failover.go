package llmgw

import (
	"context"
	"errors"
	"sync"
)

// Candidate is one routable model, in preference order.
type Candidate struct {
	Name     string // routing name (audit, breaker key)
	Upstream string // provider model id
	Provider Provider
}

// Outcome describes how a call was served.
type Outcome struct {
	Served    string // routing name of the model that answered
	Failovers int    // candidates tried before it
}

// Failover runs a request against candidates in order. It moves to the next candidate only
// for retryable errors and only before the first streamed token, so a client never receives
// output from two models. Every chunk passes the halt hook first.
type Failover struct {
	Halt       Halter
	NewBreaker func() *Breaker

	mu       sync.Mutex
	breakers map[string]*Breaker
}

func (f *Failover) breaker(name string) *Breaker {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.breakers == nil {
		f.breakers = map[string]*Breaker{}
	}
	b, ok := f.breakers[name]
	if !ok {
		nb := NewBreaker
		if f.NewBreaker != nil {
			nb = f.NewBreaker
		}
		b = nb()
		f.breakers[name] = b
	}
	return b
}

func (f *Failover) halted(ctx context.Context) error {
	if f.Halt == nil {
		return nil
	}
	if err := f.Halt.Halted(ctx); err != nil {
		return errors.Join(ErrHalted, err)
	}
	return nil
}

// Do runs req; emit is nil for non-streaming calls.
func (f *Failover) Do(ctx context.Context, cands []Candidate, req Request, emit func(Chunk) error) (Response, Outcome, error) {
	if len(cands) == 0 {
		return Response{}, Outcome{}, ErrNoCandidate
	}
	var lastErr error
	tried := 0
	for _, c := range cands {
		if err := f.halted(ctx); err != nil {
			return Response{}, Outcome{Failovers: tried}, err
		}
		br := f.breaker(c.Name)
		if !br.Allow() {
			continue
		}
		r := req
		r.Model = c.Upstream
		started := false
		var resp Response
		var err error
		if emit == nil {
			resp, err = c.Provider.Complete(ctx, r)
		} else {
			resp, err = c.Provider.Stream(ctx, r, func(ch Chunk) error {
				if herr := f.halted(ctx); herr != nil {
					return herr
				}
				started = true
				return emit(ch)
			})
		}
		out := Outcome{Served: c.Name, Failovers: tried}
		if err == nil {
			br.Success()
			return resp, out, nil
		}
		// Only upstream-health errors (5xx, 408/429, transport, malformed output) count as
		// failures. A request the provider rejects (4xx) is the caller's fault: counting it
		// would let any tenant open the model's circuit for every tenant.
		if IsRetryable(err) && !errors.Is(err, ErrHalted) && ctx.Err() == nil {
			br.Failure()
		} else {
			br.Release()
		}
		if errors.Is(err, ErrHalted) || ctx.Err() != nil {
			return resp, out, err
		}
		if started {
			return resp, out, errors.Join(ErrStreamBroken, err)
		}
		if !IsRetryable(err) {
			return resp, out, err
		}
		lastErr = err
		tried++
	}
	if lastErr == nil {
		return Response{}, Outcome{Failovers: tried}, errors.Join(ErrAllFailed, errors.New("all circuits open"))
	}
	return Response{}, Outcome{Failovers: tried}, errors.Join(ErrAllFailed, lastErr)
}
