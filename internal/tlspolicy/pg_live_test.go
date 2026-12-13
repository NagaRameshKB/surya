package tlspolicy

import (
	"context"
	"crypto/tls"
	"os"
	"strings"
	"testing"
	"time"
)

// TestPostgresLink connects to the throw-away server from scripts/pg-test.sh over TLS. It
// proves the link is TLS 1.3 and that Required mode is honest: it connects only if the server
// offers a hybrid post-quantum group (PostgreSQL 18+ ssl_groups on OpenSSL >= 3.5), and fails
// closed otherwise.
func TestPostgresLink(t *testing.T) {
	dsn, ca := os.Getenv("SURYA_TEST_PG_DSN"), os.Getenv("SURYA_TEST_PG_TLS_CA")
	if dsn == "" || ca == "" {
		t.Skip("needs scripts/pg-test.sh")
	}
	dsn = strings.Replace(dsn, "sslmode=disable", "sslmode=verify-full sslrootcert="+ca+" connect_timeout=5", 1)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := Preferred.Conn(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	st := c.PgConn().Conn().(*tls.Conn).ConnectionState()
	_ = c.Close(ctx)
	if st.Version != tls.VersionTLS13 {
		t.Fatalf("postgres link is TLS %x", st.Version)
	}
	hybrid := st.CurveID == tls.X25519MLKEM768 || st.CurveID == tls.SecP256r1MLKEM768 || st.CurveID == tls.SecP384r1MLKEM1024
	t.Logf("postgres negotiated %v (hybrid post-quantum: %v)", st.CurveID, hybrid)
	// scripts/pg-test.sh sets this when the server is PostgreSQL 18+ with ssl_groups and an
	// OpenSSL that has ML-KEM: then a classical group is a regression, not a limitation.
	if os.Getenv("SURYA_TEST_PG_EXPECT_HYBRID") == "1" && !hybrid {
		t.Fatalf("server is configured for hybrid groups but negotiated %v", st.CurveID)
	}
	r, err := Required.Conn(ctx, dsn)
	if err == nil {
		_ = r.Close(ctx)
	}
	if (err == nil) != hybrid {
		t.Errorf("required mode: err=%v, but the server's preferred-mode group was %v", err, st.CurveID)
	}
}
