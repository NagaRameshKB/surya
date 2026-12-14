package sentinel

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestShape(t *testing.T) {
	for in, want := range map[string]string{
		``:                              "-",
		`not json`:                      "raw",
		`[1,2]`:                         "=a",
		`"x"`:                           "=s",
		`{"b":1,"a":"x","c":{},"d":[]}`: "a:s,b:n,c:o,d:a",
		`{"t":true,"n":null}`:           "n:z,t:b",
	} {
		if got := Shape(in); got != want {
			t.Errorf("Shape(%q) = %q, want %q", in, got, want)
		}
	}
	var big strings.Builder
	big.WriteString("{")
	for i := range 40 {
		fmt.Fprintf(&big, `"%s%02d":1,`, strings.Repeat("k", 60), i)
	}
	big.WriteString(`"z":1}`)
	if s := Shape(big.String()); len(s) > maxShapeLen || strings.Contains(s, strings.Repeat("k", 49)) {
		t.Fatalf("shape not bounded: %d %q", len(s), s)
	}
}

func TestProfileBoundsAndCodec(t *testing.T) {
	p := NewProfile()
	var segs []Segment
	for i := range maxProfileTools + 10 {
		segs = append(segs, callSeg(fmt.Sprintf("t/%d", i), "read", fmt.Sprintf(`{"k%d":1}`, i)))
	}
	p.Learn(Flow{Segments: segs})
	if len(p.Tools) != maxProfileTools || len(p.Edges) > maxProfileEdges {
		t.Fatalf("tools %d edges %d", len(p.Tools), len(p.Edges))
	}
	for i := range maxProfileShapes + 5 {
		p.Learn(Flow{Segments: []Segment{callSeg("t/0", "read", fmt.Sprintf(`{"s%d":1}`, i))}})
	}
	if n := len(p.Tools["t/0"].Shapes); n != maxProfileShapes {
		t.Fatalf("shapes %d", n)
	}
	for i := range maxProfileEdges + 5 {
		p.Learn(Flow{Segments: []Segment{
			callSeg(fmt.Sprintf("t/%d", i/maxProfileTools), "read", `{}`),
			callSeg(fmt.Sprintf("t/%d", i%maxProfileTools), "read", `{}`),
		}})
	}
	if len(p.Edges) != maxProfileEdges {
		t.Fatalf("edges %d", len(p.Edges))
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	q, err := DecodeProfile(b)
	if err != nil || q.Runs != p.Runs || len(q.Tools) != len(p.Tools) {
		t.Fatalf("round trip: %v", err)
	}
	if e, err := DecodeProfile([]byte(`{"v":1}`)); err != nil || e.Tools == nil || e.Edges == nil {
		t.Fatalf("empty: %v", err)
	}
	for _, bad := range []string{``, `{"v":2}`, `{"v":1,"runs":-1}`, `{"v":1,"x":1}`, `{"v":1,"tools":{"a":null}}`, `[]`} {
		if _, err := DecodeProfile([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if errProfile.Error() == "" {
		t.Fatal("error text")
	}
}
