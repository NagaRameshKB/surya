// Package github verifies the two independent GitHub channels of a release (M5): HMAC-signed
// push webhooks, and Actions OIDC tokens presented by the release workflow. It holds no
// GitHub credential and makes no call to GitHub.
package github

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// MaxWebhookBytes bounds a webhook body (GitHub caps payloads at 25 MB; pushes are small).
const MaxWebhookBytes = 1 << 20

// MinSecretBytes is the shortest webhook secret accepted.
const MinSecretBytes = 32

// Errors.
var (
	ErrSignature = errors.New("github: webhook signature invalid")
	ErrPayload   = errors.New("github: webhook payload invalid")
)

var (
	deliveryRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	shaRE      = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
)

// VerifySignature checks X-Hub-Signature-256 ("sha256=" + hex HMAC-SHA256 of the raw body)
// in constant time. A short or missing secret never verifies.
func VerifySignature(secret, body []byte, header string) error {
	hexSig, ok := strings.CutPrefix(header, "sha256=")
	got, err := hex.DecodeString(hexSig)
	if !ok || err != nil || len(got) != sha256.Size || len(secret) < MinSecretBytes {
		return ErrSignature
	}
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	if !hmac.Equal(got, m.Sum(nil)) {
		return ErrSignature
	}
	return nil
}

// Sign returns the X-Hub-Signature-256 header value for body (tests and tooling).
func Sign(secret, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// ValidDelivery reports whether id is a GitHub delivery GUID.
func ValidDelivery(id string) bool { return deliveryRE.MatchString(strings.ToLower(id)) }

// Push is the subset of a push event SURYA records.
type Push struct {
	Ref          string
	After        string
	RepositoryID int64
	Repository   string
	Deleted      bool
}

// ParsePush decodes a push event body.
func ParsePush(body []byte) (Push, error) {
	var ev struct {
		Ref        string `json:"ref"`
		After      string `json:"after"`
		Deleted    bool   `json:"deleted"`
		Repository struct {
			ID       int64  `json:"id"`
			FullName string `json:"full_name"`
		} `json:"repository"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&ev); err != nil {
		return Push{}, fmt.Errorf("%w: %v", ErrPayload, err)
	}
	p := Push{Ref: ev.Ref, After: ev.After, RepositoryID: ev.Repository.ID, Repository: ev.Repository.FullName, Deleted: ev.Deleted}
	if !strings.HasPrefix(p.Ref, "refs/heads/") || p.RepositoryID <= 0 || (!p.Deleted && !shaRE.MatchString(p.After)) {
		return Push{}, fmt.Errorf("%w: not a branch push", ErrPayload)
	}
	return p, nil
}
