//go:build soak

package soak

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// progress writes the report so far, with status "running" and no checks, next to the final
// report (progress.json). bootstrap.sh uploads it every hour, so a soak cut short (a spot
// interruption, a crash) still shows its counts, events and memory trend, and an interrupted
// run's report is built from it. It returns a one-line summary for the test log.
func (r *report) progress(path string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	snap := struct {
		*report
		Status string    `json:"status"`
		Ended  time.Time `json:"ended"`
		Checks []check   `json:"checks,omitempty"`
	}{report: r, Status: "running", Ended: time.Now().UTC()}
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err == nil {
		err = writeAtomic(path, raw)
	}
	return r.summaryLocked(snap.Ended), err
}

// summaryLocked is one line of counts and the reference replicas' latest working set.
func (r *report) summaryLocked(now time.Time) string {
	var parts []string
	kinds := make([]string, 0, len(r.Tallies))
	for k := range r.Tallies {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		parts = append(parts, fmt.Sprintf("%s %d/%d", k, r.Tallies[k].OK, r.Tallies[k].OK+r.Tallies[k].Failed))
	}
	names := make([]string, 0, len(r.Memory))
	for n := range r.Memory {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if s := r.Memory[n]; len(s) > 0 && strings.HasSuffix(n, "-1") {
			parts = append(parts, fmt.Sprintf("%s %.1f MB", strings.TrimPrefix(n, project+"-"), float64(s[len(s)-1].Bytes)/1e6))
		}
	}
	return fmt.Sprintf("progress at %s: %s; %d events", now.Sub(r.Started).Round(time.Minute), strings.Join(parts, ", "), len(r.Events))
}

// writeAtomic replaces path in one step, so an upload never reads half a file.
func writeAtomic(path string, raw []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
