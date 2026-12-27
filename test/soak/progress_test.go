//go:build soak

package soak

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// progress.json is the report so far: status running, no checks, counts and memory kept,
// written whole while the load goes on.
func TestProgress(t *testing.T) {
	r := newReport(time.Hour)
	r.count("runs", nil, t.Context())
	r.count("runs", errors.New("boom"), t.Context())
	r.Memory[project+"-surya-agentgw-1"] = []memSample{{At: time.Now(), Bytes: 38_200_000}}
	r.Checks = []check{{Name: "stale"}}
	path := filepath.Join(t.TempDir(), "soak", "progress.json")
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // the load keeps counting while progress is written
		defer wg.Done()
		for range 200 {
			r.count("chat", nil, t.Context())
		}
	}()
	line, err := r.progress(path)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line, "runs 1/2") || !strings.Contains(line, "surya-agentgw-1 38.2 MB") {
		t.Errorf("summary: %s", line)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Status  string                 `json:"status"`
		Checks  []check                `json:"checks"`
		Tallies map[string]tally       `json:"tallies"`
		Memory  map[string][]memSample `json:"memory"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != "running" || got.Checks != nil || got.Tallies["runs"].Failed != 1 || len(got.Memory) != 1 {
		t.Errorf("progress.json: %s", raw)
	}
	if r.Status != "" || len(r.Checks) != 1 {
		t.Error("progress changed the report itself")
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Error("temporary file left behind")
	}
}
