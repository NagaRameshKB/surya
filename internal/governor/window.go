package governor

import "time"

// window counts events (with optional weights) inside a sliding duration. It keeps at most
// cap timestamps, enough to decide "more than limit", so memory per key is bounded.
type window struct {
	at  []time.Time
	w   []int64
	cap int
}

func newWindow(capacity int) *window { return &window{cap: max(capacity, 1)} }

// add records one event and prunes everything older than span.
func (w *window) add(now time.Time, span time.Duration, weight int64) {
	w.prune(now, span)
	w.at = append(w.at, now)
	w.w = append(w.w, weight)
	if len(w.at) > w.cap {
		w.at, w.w = w.at[1:], w.w[1:]
	}
}

func (w *window) prune(now time.Time, span time.Duration) {
	i := 0
	for i < len(w.at) && now.Sub(w.at[i]) > span {
		i++
	}
	w.at, w.w = w.at[i:], w.w[i:]
}

func (w *window) count(now time.Time, span time.Duration) int {
	w.prune(now, span)
	return len(w.at)
}

func (w *window) sum(now time.Time, span time.Duration) int64 {
	w.prune(now, span)
	var s int64
	for _, x := range w.w {
		s += x
	}
	return s
}

func (w *window) last() time.Time {
	if len(w.at) == 0 {
		return time.Time{}
	}
	return w.at[len(w.at)-1]
}
