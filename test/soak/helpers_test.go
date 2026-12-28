//go:build soak

package soak

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// These run without a stack: go test -tags=soak ./test/soak (TestSoak skips without -soak.duration).

func TestParseBytes(t *testing.T) {
	for in, want := range map[string]uint64{"900B": 900, "512KiB": 512 << 10, "123.5MiB": uint64(123.5 * (1 << 20)), "1.5GiB": 3 << 29, " 2MB ": 2e6} {
		if got, err := parseBytes(in); err != nil || got != want {
			t.Errorf("parseBytes(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "12", "-1MiB", "xMiB"} {
		if _, err := parseBytes(in); err == nil {
			t.Errorf("parseBytes(%q) accepted", in)
		}
	}
}

func TestParseReplicas(t *testing.T) {
	out := "surya-quickstart-surya-agentgw-2\t127.0.0.1:8445->8444/tcp\nsurya-quickstart-surya-agentgw-1\t127.0.0.1:8444->8444/tcp\n"
	rs, err := parseReplicas(out)
	if err != nil || len(rs) != 2 || rs[0].url != "https://localhost:8444" || !strings.HasSuffix(rs[1].name, "-2") {
		t.Fatalf("parseReplicas = %+v, %v", rs, err)
	}
	if _, err := parseReplicas("surya-quickstart-surya-gw-1\t8080/tcp"); err == nil {
		t.Error("a replica without a published port was accepted")
	}
}

func TestOutageTimes(t *testing.T) {
	h := time.Hour
	if got := outageTimes(2*h, 3*h); len(got) != 1 || got[0] != h {
		t.Errorf("2 h run: %v, want one outage at 1 h", got)
	}
	if got := outageTimes(24*h, 3*h); len(got) != 7 || got[0] != 3*h || got[6] != 21*h {
		t.Errorf("24 h run: %v, want 3 h .. 21 h", got)
	}
	if got := outageTimes(h, 0); got != nil {
		t.Errorf("no interval: %v", got)
	}
}

func TestGrowth(t *testing.T) {
	t0 := time.Unix(0, 0)
	s := func(min int, b uint64) memSample {
		return memSample{At: t0.Add(time.Duration(min) * time.Minute), Bytes: b}
	}
	samples := map[string][]memSample{
		"a": {s(0, 50), s(60, 100), s(120, 105)},
		"b": {s(0, 10), s(60, 100), s(120, 120)},
	}
	g, who, err := growth(samples, []string{"a", "b"}, t0.Add(time.Hour))
	if err != nil || who != "b" || g < 0.199 || g > 0.201 {
		t.Errorf("growth = %v %s %v, want 20%% for b (samples before the baseline ignored)", g, who, err)
	}
	// A flat series whose one low first sample and one high last sample differ by 10.6% (the
	// 2026-12-28 soak's surya-gw-1) passes; a steady 0.5%-an-hour climb still fails.
	flat, climb := []memSample{}, []memSample{}
	for m := 60; m <= 1440; m++ {
		b := uint64(19_500 + 150*(m%3) - 150)
		if m == 60 {
			b = 18_500
		}
		flat = append(flat, s(m, b))
		climb = append(climb, s(m, uint64(19_500*(1+0.005*float64(m-60)/60))))
	}
	flat = append(flat, s(1447, 20_500))
	samples = map[string][]memSample{"flat": flat, "climb": climb}
	if g, _, err := growth(samples, []string{"flat"}, t0.Add(time.Hour)); err != nil || g > 0.01 {
		t.Errorf("flat series grew %.3f (%v), want under 1%%", g, err)
	}
	if g, _, err := growth(samples, []string{"climb"}, t0.Add(time.Hour)); err != nil || g < 0.10 {
		t.Errorf("steady climb grew %.3f (%v), want over 10%%", g, err)
	}
	if _, _, err := growth(samples, []string{"a", "missing"}, t0); err == nil {
		t.Error("a reference replica without samples passed")
	}
}

func TestSuccessChecks(t *testing.T) {
	start := time.Unix(0, 0)
	r := &report{
		Started: start, Ended: start.Add(2*time.Hour + 6*time.Minute), Hourly: map[int]int{0: 5},
		Tallies: map[string]*tally{"runs": {OK: 95, Failed: 5}, "chat": {OK: 80, Failed: 20}, "halts": {OK: 3}, "runs quickstart": {OK: 50}},
	}
	got := map[string]bool{}
	for _, c := range r.successChecks(0.9) {
		got[c.Name] = c.OK
	}
	want := map[string]bool{
		"runs succeed": true, "chat succeed": false, "halts succeed": true, "streams succeed": false, "runs complete every hour": false,
		"runs quickstart succeed": true, "runs quickstart-2 succeed": false,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s ok=%v, want %v", k, got[k], v)
		}
	}
}

func TestReportStatus(t *testing.T) {
	r := newReport(time.Minute)
	r.count("runs", errors.New("boom"), t.Context())
	if r.Tallies["runs"].Failed != 1 {
		t.Fatal("failure not counted")
	}
	if err := r.overLimit(); err != nil {
		t.Errorf("no admitted stream, got %v", err)
	}
	r.Admitted = 1
	if r.overLimit() == nil {
		t.Error("an admitted stream over the limit passed")
	}
}
