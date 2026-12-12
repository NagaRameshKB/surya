package httpx

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHardenLogAndJSON(t *testing.T) {
	var logs bytes.Buffer
	h := Harden(LogRequests(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v struct{ A int }
		if err := DecodeJSON(w, r, 16, &v); err != nil {
			WriteJSON(w, http.StatusBadRequest, map[string]string{"e": "bad"})
			return
		}
		w.(http.Flusher).Flush()
		WriteJSON(w, http.StatusOK, v)
	}), slog.New(slog.NewTextHandler(&logs, nil))))
	cases := map[string]int{`{"A":1}`: 200, `{"A":1}{}`: 400, `{"B":1}`: 400, `{"A":1111111111111111}`: 400, `x`: 400}
	for body, want := range cases {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/p/sk-secret-abcdefghijklmnopqrstu", strings.NewReader(body)))
		if rec.Code != want || rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
			rec.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("%q: %d %v", body, rec.Code, rec.Header())
		}
	}
	if !strings.Contains(logs.String(), "status=400") || strings.Contains(logs.String(), "sk-secret-abcdefghijklmnopqrstu") {
		t.Fatalf("log %s", logs.String())
	}
	// Flush on a writer that is not a Flusher is a no-op.
	(&statusWriter{ResponseWriter: struct{ http.ResponseWriter }{httptest.NewRecorder()}}).Flush()
}
