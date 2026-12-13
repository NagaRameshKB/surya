package console

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Stream defaults: refresh every 500 ms; a stream lasts at most 10 minutes (the UI reconnects
// with Last-Event-ID); 4 concurrent streams per user.
const (
	DefaultPoll       = 500 * time.Millisecond
	DefaultMaxStream  = 10 * time.Minute
	DefaultMaxStreams = 4
)

// acquire reserves one live stream for the user; release with the returned func.
func (s *Service) acquire(key string) (func(), error) {
	limit := s.MaxStreams
	if limit <= 0 {
		limit = DefaultMaxStreams
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streams == nil {
		s.streams = map[string]int{}
	}
	if s.streams[key] >= limit {
		return nil, ErrBusy
	}
	s.streams[key]++
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.streams[key]--; s.streams[key] <= 0 {
			delete(s.streams, key)
		}
	}, nil
}

// stream sends the run's state and new decision traces as server-sent events, polling the
// database in the caller's scope (RLS applies to every poll, and OPA is asked again each
// time). It ends when the run finishes, the client leaves, or MaxStream passes.
//
//	event: run    data: Run        (on every change of the run row)
//	event: trace  data: Trace      (id: the trace's seq, for Last-Event-ID resumption)
//	event: end    data: Run        (the run finished)
func (s *Service) stream(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var after int64
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		if _, err := fmt.Sscan(v, &after); err != nil || after < 0 {
			return ErrInvalid
		}
	}
	run, traces, err := s.RunDetail(ctx, r.PathValue("id"), after)
	if err != nil {
		return err
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		return fmt.Errorf("console: streaming unsupported")
	}
	p, err := s.authorize(ctx, "run.read")
	if err != nil {
		return err
	}
	release, err := s.acquire(p.TenantID + "\x00" + p.Issuer + "\x00" + p.Subject)
	if err != nil {
		return err
	}
	defer release()
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	poll, limit := s.Poll, s.MaxStream
	if poll <= 0 {
		poll = DefaultPoll
	}
	if limit <= 0 {
		limit = DefaultMaxStream
	}
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	tick := time.NewTicker(poll)
	defer tick.Stop()
	var last time.Time
	for {
		if !run.UpdatedAt.Equal(last) {
			last = run.UpdatedAt
			send(w, "run", "", run)
		}
		for _, t := range traces {
			send(w, "trace", fmt.Sprint(t.Seq), t)
			after = t.Seq
		}
		if run.FinishedAt != nil && len(traces) < MaxTraces {
			send(w, "end", "", run)
			fl.Flush()
			return nil
		}
		fl.Flush()
		select {
		case <-ctx.Done():
			return nil
		case <-deadline.C:
			return nil
		case <-tick.C:
		}
		if run, traces, err = s.RunDetail(ctx, run.ID, after); err != nil {
			send(w, "error", "", errBody("stream ended"))
			fl.Flush()
			return nil
		}
	}
}

func send(w http.ResponseWriter, event, id string, v any) {
	b, _ := json.Marshal(v)
	if id != "" {
		_, _ = fmt.Fprintf(w, "id: %s\n", id)
	}
	_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
}
