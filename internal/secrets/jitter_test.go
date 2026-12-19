package secrets

import (
	"testing"
	"time"
)

// Replicas sweep at every interval plus up to 20 % jitter, never less, so they spread out.
func TestReaperJitter(t *testing.T) {
	every := 30 * time.Second
	seen := map[time.Duration]bool{}
	for range 200 {
		d := jitter(every)
		if d < every || d > every+every/5 {
			t.Fatalf("jitter %v outside [%v, %v]", d, every, every+every/5)
		}
		seen[d] = true
	}
	if len(seen) < 10 {
		t.Fatalf("no spread: %d distinct waits", len(seen))
	}
	if jitter(0) != 0 {
		t.Fatal("zero interval")
	}
}
