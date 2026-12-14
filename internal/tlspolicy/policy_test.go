package tlspolicy

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// server starts an HTTPS test server whose TLS config comes from server(nil).
func server(t *testing.T, cfg *tls.Config) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	s.TLS = cfg
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// get makes one request with a client config derived from the test server's trust roots.
func get(t *testing.T, s *httptest.Server, edit func(*tls.Config) *tls.Config) (*tls.ConnectionState, error) {
	t.Helper()
	base := s.Client().Transport.(*http.Transport).TLSClientConfig
	tr := &http.Transport{TLSClientConfig: edit(base.Clone())}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Get(s.URL)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	return resp.TLS, nil
}

func TestParse(t *testing.T) {
	for in, want := range map[string]Mode{"": Preferred, "preferred": Preferred, "required": Required} {
		if got, err := Parse(in); err != nil || got != want {
			t.Errorf("Parse(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"off", "Required", "none", "tls12"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepted", bad)
		}
	}
}

func TestHandshakes(t *testing.T) {
	same := func(c *tls.Config) *tls.Config { return c }
	classical := func(c *tls.Config) *tls.Config {
		c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
		return c
	}
	tls12 := func(c *tls.Config) *tls.Config { c.MaxVersion = tls.VersionTLS12; return c }
	cases := []struct {
		name   string
		server Mode
		client func(*tls.Config) *tls.Config
		curve  tls.CurveID // 0 = handshake must fail
	}{
		{"preferred negotiates the hybrid group", Preferred, same, tls.X25519MLKEM768},
		{"required negotiates the hybrid group", Required, Required.Apply, tls.X25519MLKEM768},
		{"preferred still serves a classical client", Preferred, classical, tls.X25519},
		{"required refuses a classical client", Required, classical, 0},
		{"preferred refuses TLS 1.2", Preferred, tls12, 0},
		{"required refuses TLS 1.2", Required, tls12, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st, err := get(t, server(t, c.server.Apply(nil)), c.client)
			if c.curve == 0 {
				if err == nil {
					t.Fatalf("handshake succeeded: version %x curve %v", st.Version, st.CurveID)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if st.Version != tls.VersionTLS13 || st.CurveID != c.curve {
				t.Errorf("version %x curve %v, want TLS 1.3 with %v", st.Version, st.CurveID, c.curve)
			}
		})
	}
	// A Required client refuses a server that offers only classical groups.
	legacy := server(t, &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519}})
	if _, err := get(t, legacy, Required.Apply); err == nil {
		t.Error("required client accepted a classical-only server")
	}
	if _, err := get(t, legacy, Preferred.Apply); err != nil {
		t.Errorf("preferred client refused a classical TLS 1.3 server: %v", err)
	}
}

func TestApplyKeepsTrustAndDoesNotMutate(t *testing.T) {
	base := &tls.Config{ServerName: "db", MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	got := Required.Apply(base)
	if got.ServerName != "db" || got.MinVersion != tls.VersionTLS13 || got.MaxVersion != 0 || len(got.CurvePreferences) != 3 {
		t.Errorf("Apply = %+v", got)
	}
	if base.MinVersion != tls.VersionTLS12 || base.CurvePreferences != nil {
		t.Error("Apply mutated its input")
	}
	if p := Preferred.Apply(&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}); p.CurvePreferences != nil {
		t.Error("preferred kept a classical-only curve list")
	}
}

func TestIsLocal(t *testing.T) {
	for h, want := range map[string]bool{
		"localhost": true, "127.0.0.1": true, "::1": true, "127.0.0.1:5432": true, "/var/run/postgresql": true,
		"db.example": false, "10.0.0.1": false, "": false, "localhost.evil.example": false,
	} {
		if IsLocal(h) != want {
			t.Errorf("IsLocal(%q) = %v", h, !want)
		}
	}
}

func TestHardenTransport(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer plain.Close()
	for _, m := range []Mode{Preferred, Required} {
		tr := &http.Transport{}
		m.HardenTransport(tr)
		c := &http.Client{Transport: tr}
		if tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
			t.Errorf("%s: MinVersion %x", m, tr.TLSClientConfig.MinVersion)
		}
		resp, err := c.Get(plain.URL) // loopback plaintext is always allowed
		if err != nil {
			t.Fatalf("%s: loopback: %v", m, err)
		}
		_ = resp.Body.Close()
		_, err = c.Get("http://surya-test.invalid/")
		if refused := errors.Is(err, ErrPlaintext); refused != (m == Required) {
			t.Errorf("%s: remote plaintext refused=%v err=%v", m, refused, err)
		}
	}
}

func TestHardenDefaultTransport(t *testing.T) {
	saved := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = saved })
	http.DefaultTransport = saved.(*http.Transport).Clone()
	if err := Preferred.HardenDefaultTransport(); err != nil {
		t.Fatal(err)
	}
	if http.DefaultTransport.(*http.Transport).TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Error("default transport not hardened")
	}
	http.DefaultTransport = roundTripFunc(nil)
	if err := Preferred.HardenDefaultTransport(); err == nil {
		t.Error("unknown default transport accepted")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestApplyPG(t *testing.T) {
	parse := func(dsn string) *pgconn.Config {
		c, err := pgconn.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// prefer = TLS first, plaintext fallback. Preferred keeps both; TLS is 1.3 only.
	c := parse("host=db.example user=x sslmode=prefer")
	if err := Preferred.ApplyPG(c); err != nil || c.TLSConfig.MinVersion != tls.VersionTLS13 || len(c.Fallbacks) != 1 {
		t.Errorf("preferred/prefer: %v %+v", err, c.Fallbacks)
	}
	// Required accepts only verified TLS to a remote database and restricts groups.
	c = parse("host=db.example user=x sslmode=verify-full")
	if err := Required.ApplyPG(c); err != nil || c.TLSConfig == nil || len(c.Fallbacks) != 0 || len(c.TLSConfig.CurvePreferences) != 3 {
		t.Errorf("required/verify-full: %v %+v", err, c.Fallbacks)
	}
	c = parse("host=db.example user=x sslmode=verify-ca")
	if err := Required.ApplyPG(c); err != nil || c.TLSConfig == nil {
		t.Errorf("required/verify-ca: %v", err)
	}
	// TLS that verifies no certificate is refused like plaintext (L10).
	for _, mode := range []string{"require", "prefer", "allow"} {
		if err := Required.ApplyPG(parse("host=db.example user=x sslmode=" + mode)); err == nil {
			t.Errorf("required accepted unverified sslmode=%s to a remote database", mode)
		}
	}
	if err := Required.ApplyPG(parse("host=127.0.0.1 user=x sslmode=require")); err != nil {
		t.Errorf("required refused unverified TLS to a local database: %v", err)
	}
	if err := Required.ApplyPG(parse("host=db.example user=x sslmode=disable")); err == nil {
		t.Error("required accepted plaintext to a remote database")
	}
	for _, dsn := range []string{"host=/var/run/postgresql user=x sslmode=disable", "host=127.0.0.1 user=x sslmode=disable"} {
		if err := Required.ApplyPG(parse(dsn)); err != nil {
			t.Errorf("required refused local %q: %v", dsn, err)
		}
	}
}

func TestForLink(t *testing.T) {
	for _, c := range []struct {
		global Mode
		link   string
		want   Mode
	}{
		{Preferred, "", Preferred},
		{Required, "", Required},
		{Preferred, "required", Required},
		{Required, "required", Required},
		{Preferred, "preferred", Preferred},
	} {
		if got, err := ForLink(c.global, c.link); err != nil || got != c.want {
			t.Errorf("ForLink(%q, %q) = %q, %v; want %q", c.global, c.link, got, err, c.want)
		}
	}
	for _, c := range []struct {
		global Mode
		link   string
	}{{Required, "preferred"}, {Preferred, "optional"}, {Required, "off"}} {
		if got, err := ForLink(c.global, c.link); err == nil {
			t.Errorf("ForLink(%q, %q) = %q, want an error (fail closed)", c.global, c.link, got)
		}
	}
}
