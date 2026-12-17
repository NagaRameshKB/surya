// Package devmode marks and refuses development material: the keys, secrets and certificates
// the quick start generates (docs/design/quickstart.md). A gateway accepts them only when
// started with -development, which relaxes nothing else (P4), and says so (P5).
package devmode

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Organization is the subject O of the development CA and every certificate it issues.
const Organization = "SURYA development (quick start)"

// SecretPrefix marks a development secret value (SURYA_KEK, SURYA_CACHE_KEY): "dev:<value>".
// Development signing keys carry signing.DevPrefix instead.
const SecretPrefix = "dev:"

// Header is set on every response of a gateway running in development mode.
const Header = "Surya-Development-Mode"

// ErrRefused is returned for development material in a process without -development.
var ErrRefused = errors.New("development material refused: the quick start's keys and certificates " +
	"work only in a gateway started with -development, never in production")

// Secret strips the development marking from a secret value. A marked value fails unless
// allow is set; an unmarked value is returned unchanged.
func Secret(name, value string, allow bool) (string, error) {
	v, dev := strings.CutPrefix(value, SecretPrefix)
	if dev && !allow {
		return "", fmt.Errorf("%s: %w", name, ErrRefused)
	}
	return v, nil
}

// IsDevelopmentCert reports whether c carries the development marking.
func IsDevelopmentCert(c *x509.Certificate) bool {
	return slices.Contains(c.Subject.Organization, Organization) ||
		slices.Contains(c.Issuer.Organization, Organization)
}

// CheckCertFiles refuses, unless allow is set, any PEM file among paths holding a development
// certificate (serving pairs, client pairs, CA files, the CA bundle). Empty paths and files
// that do not exist are skipped: the component that needs them reports that. A file that is
// not PEM at all is skipped too (a key file named among them is not a certificate).
func CheckCertFiles(allow bool, paths ...string) error {
	if allow {
		return nil
	}
	for _, p := range paths {
		if p == "" {
			continue
		}
		raw, err := os.ReadFile(filepath.Clean(p))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("devmode: %s: %w", p, err)
		}
		for block, rest := pem.Decode(raw); block != nil; block, rest = pem.Decode(rest) {
			if block.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err == nil && IsDevelopmentCert(c) {
				return fmt.Errorf("%s holds a certificate for %q: %w", p, c.Subject.CommonName, ErrRefused)
			}
		}
	}
	return nil
}

// Announce logs a warning when development mode is on.
func Announce(log *slog.Logger, on bool, process string) {
	if on {
		log.Warn("DEVELOPMENT MODE: quick-start keys and certificates are accepted; never run this in production",
			"process", process)
	}
}

// Mark sets Header on every response when development mode is on.
func Mark(on bool, h http.Handler) http.Handler {
	if !on {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(Header, "quick-start")
		h.ServeHTTP(w, r)
	})
}

// SystemCABundle is the CA bundle file Go reads on Linux: SSL_CERT_FILE, else the
// Debian/Alpine path the images mount (deploy/compose: SURYA_CA_BUNDLE).
func SystemCABundle(getenv func(string) string) string {
	if f := getenv("SSL_CERT_FILE"); f != "" {
		return f
	}
	return "/etc/ssl/certs/ca-certificates.crt"
}

// DSNRootCert returns the sslrootcert file named in a key=value or URL PostgreSQL DSN.
func DSNRootCert(dsn string) string {
	if m := rootCertRE.FindStringSubmatch(dsn); m != nil {
		return m[1]
	}
	return ""
}

var rootCertRE = regexp.MustCompile(`(?:^|[\s?&])sslrootcert=([^&\s]+)`)

// Preflight is what each gateway runs before it connects anywhere: it refuses development
// certificates among files, the CA bundle and the database root certificate unless allow is
// set, and announces development mode when it is.
func Preflight(allow bool, log *slog.Logger, process string, getenv func(string) string, dsn string, files ...string) error {
	files = append(files, SystemCABundle(getenv), DSNRootCert(dsn))
	if err := CheckCertFiles(allow, files...); err != nil {
		return fmt.Errorf("%s: %w", process, err)
	}
	Announce(log, allow, process)
	return nil
}
