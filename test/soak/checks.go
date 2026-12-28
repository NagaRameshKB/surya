//go:build soak

package soak

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/NagaRameshKB/surya/internal/tlspolicy"
)

// check is one end-of-run assertion in the report.
type check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

func result(name string, err error, okDetail string) check {
	if err != nil {
		return check{Name: name, Detail: err.Error()}
	}
	return check{Name: name, OK: true, Detail: okDetail}
}

// psql runs one query in the stack's database as the admin role and returns its rows.
func psql(ctx context.Context, q string) ([]string, error) {
	out, err := docker(ctx, "exec", container("postgres", 1), "psql", "-U", "surya_admin", "-d", "surya", "-tAc", q)
	if err != nil {
		return nil, err
	}
	if out == "" {
		return nil, nil
	}
	return strings.Split(out, "\n"), nil
}

func count(ctx context.Context, q string) (int, error) {
	rows, err := psql(ctx, q)
	if err != nil || len(rows) != 1 {
		return 0, errors.Join(fmt.Errorf("count: %d rows", len(rows)), err)
	}
	return strconv.Atoi(rows[0])
}

// checkLeases: every tenant leased credentials (each demo-ops call takes one), and no lease is
// left past expiry plus the revocation retry grace (30 s) without both its own revocation and
// the backend's (the demo token service confirmed it).
func checkLeases(ctx context.Context) check {
	n, err := count(ctx, `SELECT count(*) FROM surya.secret_leases WHERE expires_at + interval '30 seconds' < now()
		AND (revoked_at IS NULL OR backend_revoked_at IS NULL)`)
	rows, err2 := psql(ctx, `SELECT t.name || '=' || count(l.id) FROM surya.tenants t
		LEFT JOIN surya.secret_leases l ON l.tenant_id = t.id GROUP BY t.name ORDER BY t.name`)
	err = errors.Join(err, err2)
	if err == nil {
		err = leaseCounts(rows, n)
	}
	return result("leases revoked", err, strings.Join(rows, " ")+" leases, all revoked")
}

// leaseCounts fails when a tenant leased nothing or n leases were left unrevoked.
func leaseCounts(rows []string, n int) error {
	if len(rows) < len(tenants) {
		return fmt.Errorf("%d tenants, want %d", len(rows), len(tenants))
	}
	for _, r := range rows {
		if strings.HasSuffix(r, "=0") {
			return fmt.Errorf("no lease issued (%s): the soak did not exercise revocation", r)
		}
	}
	if n > 0 {
		return fmt.Errorf("%d leases past expiry without full revocation (%s)", n, strings.Join(rows, " "))
	}
	return nil
}

// checkHalts: every halt the driver issued is in the ledger exactly once (event_id dedup).
func checkHalts(ctx context.Context, runs []string) check {
	rows, err := psql(ctx, `SELECT payload::jsonb->>'run_id', count(*) FROM surya.audit_records
		WHERE event_type = 'killswitch.halt' AND payload::jsonb->>'reason' = 'soak halt' GROUP BY 1`)
	got := map[string]int{}
	for _, r := range rows {
		id, n, _ := strings.Cut(r, "|")
		got[id], _ = strconv.Atoi(n)
	}
	var bad []string
	for _, r := range runs {
		if got[r] != 1 {
			bad = append(bad, fmt.Sprintf("%s:%d", r, got[r]))
		}
	}
	if err == nil && len(bad) > 0 {
		err = fmt.Errorf("halts not recorded exactly once (run:records): %s", strings.Join(bad, " "))
	}
	return result("halts audited once", err, fmt.Sprintf("%d halts, one record each", len(runs)))
}

// checkAuditChains runs `surya audit verify` for every tenant against the stack's database.
func checkAuditChains(ctx context.Context, dir string) check {
	ids, err := psql(ctx, `SELECT id FROM surya.tenants ORDER BY id`)
	dsn := os.Getenv("SURYA_ADMIN_DSN")
	if err == nil && dsn == "" {
		err = errors.New("SURYA_ADMIN_DSN is not set (run through test/soak/soak.sh)")
	}
	if err == nil && len(ids) < len(tenants) {
		err = fmt.Errorf("%d tenants, want %d", len(ids), len(tenants))
	}
	for _, t := range ids {
		if err != nil {
			break
		}
		_, err = docker(ctx, "run", "--rm", "--network", project+"_data",
			"-v", filepath.Join(dir, "pki", "ca.crt")+":/etc/surya/pki/ca.crt:ro",
			"-e", "SURYA_AUDIT_DSN="+dsn, "-e", "SURYA_POST_QUANTUM_TLS=required",
			image("surya"), "audit", "verify", "--tenant", t)
	}
	return result("audit chains verify", err, fmt.Sprintf("%d tenants", len(ids)))
}

func image(bin string) string {
	reg, ver := os.Getenv("SURYA_REGISTRY"), os.Getenv("SURYA_VERSION")
	if reg == "" {
		reg = "localhost/surya"
	}
	if ver == "" {
		ver = "dev"
	}
	return reg + "/" + bin + ":" + ver
}

// checkNATS: the halt-audit spool is drained and no console stream slot is left.
func checkNATS(ctx context.Context, dir string) []check {
	js, closeNC, err := natsJS(dir)
	if err != nil {
		return []check{result("halt-audit spool empty", err, ""), result("no stream slots left", err, "")}
	}
	defer closeNC()
	spool := func() error {
		st, err := js.Stream(ctx, "SURYA_HALT_AUDIT")
		if err != nil {
			return err
		}
		if n := st.CachedInfo().State.Msgs; n != 0 {
			return fmt.Errorf("%d events still spooled", n)
		}
		return nil
	}
	slots := func() error {
		kv, err := js.KeyValue(ctx, "surya_console_streams")
		if err != nil {
			return err
		}
		keys, err := kv.Keys(ctx)
		if errors.Is(err, jetstream.ErrNoKeysFound) {
			return nil
		}
		if err == nil {
			err = fmt.Errorf("%d slots still held", len(keys))
		}
		return err
	}
	return []check{result("halt-audit spool empty", spool(), "0 messages"), result("no stream slots left", slots(), "0 slots")}
}

// natsJS connects as surya-agentgw (its quick-start client certificate) on loopback.
func natsJS(dir string) (jetstream.JetStream, func(), error) {
	pem, err := os.ReadFile(filepath.Join(dir, "pki", "ca.crt")) // #nosec G304 -- the quick-start dir
	if err != nil {
		return nil, nil, err
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "pki", "surya-agentgw", "tls.crt"), filepath.Join(dir, "pki", "surya-agentgw", "tls.key"))
	if err != nil {
		return nil, nil, err
	}
	cfg := tlspolicy.Required.Apply(&tls.Config{RootCAs: roots, ServerName: "nats", Certificates: []tls.Certificate{cert}})
	nc, err := nats.Connect("tls://127.0.0.1:4222", nats.Secure(cfg), nats.Timeout(10*time.Second))
	if err != nil {
		return nil, nil, err
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return nil, nil, err
	}
	return js, nc.Close, nil
}

// growth returns the largest relative growth among the reference replicas, with the offending
// container: the median working set of the last window against that of the first window after
// base. A window is an hour, or a quarter of the span on a short run. Medians keep a single
// sample's wobble (1 MB is 5% of a 20 MB gateway) from deciding the check; steady growth moves
// both medians and still fails it.
func growth(samples map[string][]memSample, refs []string, base time.Time) (float64, string, error) {
	worst, who := 0.0, ""
	sort.Strings(refs)
	for _, name := range refs {
		var after []memSample
		for _, s := range samples[name] {
			if !s.At.Before(base) {
				after = append(after, s)
			}
		}
		if len(after) < 2 {
			return 0, name, fmt.Errorf("%s: not enough memory samples after %s", name, base.Format(time.RFC3339))
		}
		first, last := after[0].At, after[len(after)-1].At
		w := min(time.Hour, last.Sub(first)/4)
		var head, tail []uint64
		for _, s := range after {
			if s.At.Sub(first) <= w {
				head = append(head, s.Bytes)
			}
			if last.Sub(s.At) <= w {
				tail = append(tail, s.Bytes)
			}
		}
		h, l := median(head), median(tail)
		if h == 0 {
			return 0, name, fmt.Errorf("%s: no working set after %s", name, base.Format(time.RFC3339))
		}
		if g := l/h - 1; g > worst || who == "" {
			worst, who = g, name
		}
	}
	return worst, who, nil
}

// median of a non-empty set of readings.
func median(v []uint64) float64 {
	v = slices.Clone(v)
	slices.Sort(v)
	n := len(v)
	if n%2 == 1 {
		return float64(v[n/2])
	}
	return (float64(v[n/2-1]) + float64(v[n/2])) / 2
}
