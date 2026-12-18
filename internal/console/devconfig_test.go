package console

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// TestConfigJSONDevelopmentAndScopes: the UI learns the extra sign-in scopes (the quick start's
// Dex) and shows the development banner only when the gateway runs with -development.
func TestConfigJSONDevelopmentAndScopes(t *testing.T) {
	for _, dev := range []bool{false, true} {
		s := &Service{
			Issuer: "https://dex.localhost:5556/dex", ClientID: "surya-console", Development: dev,
			Scopes: []string{"groups", "audience:server:client_id:surya-agentgw"},
		}
		rec := httptest.NewRecorder()
		s.uiConfig(rec, httptest.NewRequest("GET", "/console/config.json", nil))
		var got struct {
			Scopes      []string `json:"scopes"`
			Development bool     `json:"development"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Development != dev || len(got.Scopes) != 2 || got.Scopes[0] != "groups" {
			t.Errorf("dev=%v: %s", dev, rec.Body.String())
		}
	}
}
