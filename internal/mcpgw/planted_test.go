package mcpgw

import (
	"encoding/json"
	"testing"
)

func TestWithText(t *testing.T) {
	for in, want := range map[string]string{
		`[]`:                            `[{"text":"X","type":"text"}]`,
		`[{"type":"image","data":"a"}]`: `[{"data":"a","type":"image"},{"text":"X","type":"text"}]`,
		`[{"type":"image"},{"type":"text","text":"a"},{"type":"text","text":"b"}]`: `[{"type":"image"},{"text":"a\n\nX","type":"text"},{"text":"b","type":"text"}]`,
	} {
		got, err := withText([]byte(in), "X")
		raw, _ := json.Marshal(got)
		if err != nil || string(raw) != want {
			t.Errorf("%s: %s %v", in, raw, err)
		}
	}
	if _, err := withText([]byte(`{}`), "X"); err == nil {
		t.Error("content that is no list")
	}
}
