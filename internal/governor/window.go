package governor

import "time"

// window counts events inside a sliding duration. It keeps at most cap timestamps, enough to
// decide "more than limit", so memory per key is bounded.
type window struct {
	at  []time.Time
	cap int
}

func newWindow(capacity int) *window { return &window{cap: max(capacity, 1)} }

// add records one event and prunes everything older than span.
func (w *window) add(now time.Time, span time.Duration) {
	w.prune(now, span)
	w.at = append(w.at, now)
	if len(w.at) > w.cap {
		w.at = w.at[1:]
	}
}

func (w *window) prune(now time.Time, span time.Duration) {
	i := 0
	for i < len(w.at) && now.Sub(w.at[i]) > span {
		i++
	}
	w.at = w.at[i:]
}

func (w *window) count(now time.Time, span time.Duration) int {
	w.prune(now, span)
	return len(w.at)
}

func (w *window) last() time.Time {
	if len(w.at) == 0 {
		return time.Time{}
	}
	return w.at[len(w.at)-1]
}
