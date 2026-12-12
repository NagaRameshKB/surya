package a2agw

import (
	"errors"
	"math"
	"testing"
)

// Vectors from RFC 8785 §3.2.2 / Appendix B.
func TestES6Numbers(t *testing.T) {
	cases := map[float64]string{
		0: "0", math.Copysign(0, -1): "0", 1: "1", -1: "-1", 4.5: "4.5", 0.002: "0.002",
		1e-27: "1e-27", 1e30: "1e+30", 1e21: "1e+21", 1e20: "100000000000000000000",
		333333333.3333333: "333333333.3333333", 9007199254740992: "9007199254740992",
		295147905179352830000: "295147905179352830000", 5e-324: "5e-324",
		1.7976931348623157e+308: "1.7976931348623157e+308", -1.7976931348623157e+308: "-1.7976931348623157e+308",
		0.000001: "0.000001", 0.0000001: "1e-7", 123e-20: "1.23e-18", 1.5e300: "1.5e+300",
		-0.0000033: "-0.0000033", 9.999999999999997e+22: "9.999999999999997e+22",
	}
	for f, want := range cases {
		if got, err := es6Number(f); err != nil || got != want {
			t.Errorf("%v: got %q want %q (%v)", f, got, want, err)
		}
	}
	for _, f := range []float64{math.NaN(), math.Inf(1)} {
		if _, err := es6Number(f); !errors.Is(err, ErrJCS) {
			t.Errorf("%v accepted", f)
		}
	}
}

func TestCanonicalize(t *testing.T) {
	cases := map[string]string{
		`{"numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001]}`:                              `{"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27]}`,
		`{"string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/"}`:                                                     `{"string":"€$\u000f\nA'B\"\\\\\"/"}`,
		`{"literals": [null, true, false]}`:                                                                               `{"literals":[null,true,false]}`,
		`{"\u20ac":"Euro","\r":"CR","\ufb33":"Hebrew","1":"One","\ud83d\ude00":"Smiley","\u0080":"Ctl","\u00f6":"Latin"}`: `{"\r":"CR","1":"One","` + "\u0080" + `":"Ctl","ö":"Latin","€":"Euro","😀":"Smiley","` + "\ufb33" + `":"Hebrew"}`,
		`{"b":[],"a":{"d":{},"c":"\t\b\f"}}`:                                                                              `{"a":{"c":"\t\b\f","d":{}},"b":[]}`,
		`"<&>\u2028"`:                                                                                                     "\"<&>\u2028\"",
	}
	for in, want := range cases {
		got, err := Canonicalize([]byte(in))
		if err != nil || string(got) != want {
			t.Errorf("%s:\n got %s\nwant %s (%v)", in, got, want, err)
		}
	}
	for _, bad := range []string{`{`, `{} {}`, "\"\xff\"", `1e400`} {
		if _, err := Canonicalize([]byte(bad)); !errors.Is(err, ErrJCS) {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
}
