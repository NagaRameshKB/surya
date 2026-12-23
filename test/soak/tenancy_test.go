//go:build soak

package soak

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestRefused(t *testing.T) {
	for code, want := range map[int]bool{http.StatusForbidden: true, http.StatusNotFound: true, http.StatusOK: false, http.StatusAccepted: false} {
		if got, err := refused(code, nil); got != want || err != nil {
			t.Errorf("refused(%d) = %v, %v; want %v", code, got, err, want)
		}
	}
	for _, code := range []int{0, http.StatusServiceUnavailable, http.StatusUnauthorized} {
		if _, err := refused(code, errors.New("x")); err == nil {
			t.Errorf("refused(%d): a failed probe counted as an answer", code)
		}
	}
}

func TestCheckIsolation(t *testing.T) {
	r := newReport(0)
	if c := r.checkIsolation(); c.OK {
		t.Error("passed without a probe")
	}
	r.isolation(nil, nil, t.Context())
	if c := r.checkIsolation(); !c.OK {
		t.Errorf("one clean probe failed: %s", c.Detail)
	}
	r.isolation([]string{"operator-2 read run r1: 200"}, nil, t.Context())
	if c := r.checkIsolation(); c.OK || !strings.Contains(c.Detail, "r1") {
		t.Errorf("a leak passed: %+v", c)
	}
}

func TestCheckRestarts(t *testing.T) {
	r := newReport(0)
	if c := r.checkRestarts(); !c.OK {
		t.Errorf("a soak too short to restart failed: %s", c.Detail)
	}
	r.Events = []string{"t restart surya-quickstart-surya-agentgw-2", "t postgres outage", "t restart surya-quickstart-surya-agentgw-3"}
	if c := r.checkRestarts(); c.OK {
		t.Error("restarts of one gateway only passed")
	}
	r.Events = append(r.Events, "t restart surya-quickstart-surya-gw-2")
	if c := r.checkRestarts(); !c.OK || c.Detail != "3 restarts" {
		t.Errorf("restarts of both gateways: %+v", c)
	}
}

// Going round the killable replicas alternates the gateways, so two restarts cover both.
func TestKillableAlternates(t *testing.T) {
	ks := killable()
	for i := range ks {
		if strings.Contains(ks[i], "agentgw") == strings.Contains(ks[(i+1)%len(ks)], "agentgw") {
			t.Fatalf("consecutive restarts hit the same gateway: %v", ks)
		}
		if strings.HasSuffix(ks[i], "-1") {
			t.Fatalf("reference replica %s is killable", ks[i])
		}
	}
}

func TestLeaseCounts(t *testing.T) {
	for name, tc := range map[string]struct {
		rows []string
		n    int
		ok   bool
	}{
		"both tenants, all revoked": {[]string{"quickstart=40", "quickstart-2=38"}, 0, true},
		"no lease issued":           {[]string{"quickstart=0", "quickstart-2=0"}, 0, false},
		"one tenant idle":           {[]string{"quickstart=40", "quickstart-2=0"}, 0, false},
		"one tenant only":           {[]string{"quickstart=40"}, 0, false},
		"unrevoked":                 {[]string{"quickstart=40", "quickstart-2=38"}, 2, false},
	} {
		if err := leaseCounts(tc.rows, tc.n); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTenantUsers(t *testing.T) {
	if len(tenants) != 2 || tenants[1] != (users{"quickstart-2", "operator-2", "approver-2", "admin-2"}) || tenants[0].admin != "admin" {
		t.Fatalf("tenants: %+v", tenants)
	}
}
