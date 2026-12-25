package supervise

import (
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/sentinel"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

func size(f stored) (n int) {
	for _, s := range f.Segments {
		n += cost(s)
	}
	return n
}

func TestTrimKeepsTheRunTainted(t *testing.T) {
	call := sentinel.Segment{Kind: sentinel.KindToolCall, Tool: "a/b", Risk: "read", Text: "{}"}
	out := func(n int) sentinel.Segment {
		return sentinel.Segment{Kind: sentinel.KindToolOutput, Tool: "a/b", Text: strings.Repeat("x", n)}
	}
	small := stored{Segments: []sentinel.Segment{call, out(10)}}
	if got := small.trim(); got.Trimmed || got.Segments[1].Text != small.Segments[1].Text {
		t.Fatalf("a small flow changed: %+v", got)
	}
	var f stored
	for range 10 {
		f.Segments = append(f.Segments, call, out(maxText+5))
	}
	got := f.trim()
	if size(got) > maxFlow || got.Trimmed || len(got.Segments) != 20 {
		t.Fatalf("outputs go first: %d bytes, trimmed %v, %d segments", size(got), got.Trimmed, len(got.Segments))
	}
	if got.Segments[1].Text != "" || len(got.Segments[19].Text) != maxText || got.Segments[0].Text != "{}" {
		t.Fatal("the oldest output should have lost its text, the newest not, and no call")
	}
	if len(f.Segments[1].Text) != maxText+5 {
		t.Fatal("trim changed the flow that is about to be scored")
	}
	long := stored{Segments: []sentinel.Segment{out(1)}}
	for range 3000 {
		long.Segments = append(long.Segments, call)
	}
	got = long.trim()
	if size(got) > maxFlow+overhead || !got.Trimmed || got.Segments[0].Kind != sentinel.KindToolOutput {
		t.Fatalf("a long run: %d bytes, trimmed %v, starts with %+v", size(got), got.Trimmed, got.Segments[0])
	}
}

func TestSealBindsTheFlowToItsRun(t *testing.T) {
	s, err := NewSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	p := tenancy.Principal{TenantID: "t", EnvironmentID: "e"}
	b, err := s.seal(p, "r", stored{Segments: []sentinel.Segment{{Text: "secret"}}})
	if err != nil || strings.Contains(string(b), "secret") {
		t.Fatalf("%q %v", b, err)
	}
	if f, err := s.open(p, "r", b); err != nil || f.Segments[0].Text != "secret" {
		t.Fatalf("%+v %v", f, err)
	}
	if _, err := s.open(p, "other", b); err == nil {
		t.Error("opened for another run")
	}
	if _, err := s.open(tenancy.Principal{TenantID: "u", EnvironmentID: "e"}, "r", b); err == nil {
		t.Error("opened for another tenant")
	}
	if _, err := s.open(p, "r", b[:3]); err == nil {
		t.Error("opened a stump")
	}
	big, err := s.seal(p, "r", f0().trim())
	if err != nil || len(big) > 400000 { // the CHECK in migration 0024
		t.Errorf("a full flow takes %d bytes: %v", len(big), err)
	}
	if _, err := NewSealer([]byte("short")); err == nil {
		t.Error("short key")
	}
}

// f0 is a run that read far too much of what JSON would escape.
func f0() (f stored) {
	for range 40 {
		f.Segments = append(f.Segments, sentinel.Segment{Kind: sentinel.KindToolOutput, Tool: "a/b", Text: strings.Repeat("\x01<\xff", maxText)})
	}
	return f
}
