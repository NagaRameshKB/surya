package gwconfig

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// CertFiles names every certificate the gateway loads, so -development can be enforced on all
// of them: its own, the NATS client's, and each model link's CA and client certificate.
func TestCertFilesListsEveryCertificate(t *testing.T) {
	raw, err := os.ReadFile("../../../deploy/gateway/gateway.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(raw), "base_url: http://vllm.models.svc:8000/v1",
		"base_url: https://vllm.models.svc:8443/v1\n    tls: {ca_file: /etc/surya/pki/ca.crt, cert_file: /etc/surya/pki/client/tls.crt, key_file: /k}", 1)
	doc += "tls: {cert_file: /etc/surya/tls/tls.crt, key_file: /etc/surya/tls/tls.key}\n"
	c, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	got := c.CertFiles()
	for _, want := range []string{"/etc/surya/tls/tls.crt", "/etc/surya/pki/ca.crt", "/etc/surya/pki/client/tls.crt"} {
		if !slices.Contains(got, want) {
			t.Errorf("CertFiles %v lacks %s", got, want)
		}
	}
}
