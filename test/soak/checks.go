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

// checkLeases: no lease is left past expiry plus the revocation retry grace (30 s) without
// both its own revocation and the backend's.
func checkLeases(ctx context.Context) check {
	n, err := count(ctx, `SELECT count(*) FROM surya.secret_leases WHERE expires_at + interval '30 seconds' < now()
		AND (revoked_at IS NULL OR backend_revoked_at IS NULL)`)
	total, err2 := count(ctx, `SELECT count(*) FROM surya.secret_leases`)
	if err = errors.Join(err, err2); err == nil && n > 0 {
		err = fmt.Errorf("%d of %d leases past expiry without full revocation", n, total)
	}
	return result("leases revoked", err, fmt.Sprintf("%d leases, all revoked", total))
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
	tenants, err := psql(ctx, `SELECT id FROM surya.tenants ORDER BY id`)
	dsn := os.Getenv("SURYA_ADMIN_DSN")
	if err == nil && dsn == "" {
		err = errors.New("SURYA_ADMIN_DSN is not set (run through test/soak/soak.sh)")
	}
	for _, t := range tenants {
		if err != nil {
			break
		}
		_, err = docker(ctx, "run", "--rm", "--network", project+"_data",
			"-v", filepath.Join(dir, "pki", "ca.crt")+":/etc/surya/pki/ca.crt:ro",
			"-e", "SURYA_AUDIT_DSN="+dsn, "-e", "SURYA_POST_QUANTUM_TLS=required",
			image("surya"), "audit", "verify", "--tenant", t)
	}
	return result("audit chains verify", err, fmt.Sprintf("%d tenants", len(tenants)))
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

// growth returns the largest relative growth among the reference replicas between the first
// sample at or after base and the last sample, with the offending container.
func growth(samples map[string][]memSample, refs []string, base time.Time) (float64, string, error) {
	worst, who := 0.0, ""
	sort.Strings(refs)
	for _, name := range refs {
		var first, last *memSample
		for i := range samples[name] {
			s := &samples[name][i]
			if first == nil && !s.At.Before(base) {
				first = s
			}
			last = s
		}
		if first == nil || last == nil || first == last || first.Bytes == 0 {
			return 0, name, fmt.Errorf("%s: not enough memory samples after %s", name, base.Format(time.RFC3339))
		}
		if g := float64(last.Bytes)/float64(first.Bytes) - 1; g > worst || who == "" {
			worst, who = g, name
		}
	}
	return worst, who, nil
}
