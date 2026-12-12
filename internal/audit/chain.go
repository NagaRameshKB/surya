package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// GenesisHash is the prev_hash of the first record of every tenant chain.
var GenesisHash = strings.Repeat("0", 64)

// Record is one link of the chain, as stored.
type Record struct {
	TenantID      string    `json:"tenant_id"`
	Seq           int64     `json:"seq"`
	EnvironmentID string    `json:"environment_id,omitempty"`
	OccurredAt    time.Time `json:"occurred_at"`
	EventType     string    `json:"event_type"`
	Actor         string    `json:"actor"`
	Payload       string    `json:"payload"`
	PrevHash      string    `json:"prev_hash"`
	Hash          string    `json:"hash"`
}

// ComputeHash returns the link hash; it must match surya.audit_chain() byte for byte.
func ComputeHash(r Record) string {
	pre := strings.Join([]string{
		r.PrevHash,
		strconv.FormatInt(r.Seq, 10),
		r.TenantID,
		r.EnvironmentID,
		strconv.FormatInt(r.OccurredAt.UnixMicro(), 10),
		r.EventType,
		r.Actor,
		r.Payload,
	}, "\n")
	sum := sha256.Sum256([]byte(pre))
	return hex.EncodeToString(sum[:])
}

// Head identifies the last verified link; publish it externally as an anchor.
type Head struct {
	Seq  int64
	Hash string
}

func (h Head) String() string { return fmt.Sprintf("%d:%s", h.Seq, h.Hash) }

// ParseHead parses "seq:hash".
func ParseHead(s string) (Head, error) {
	seqStr, hash, ok := strings.Cut(s, ":")
	seq, err := strconv.ParseInt(seqStr, 10, 64)
	if !ok || err != nil || seq < 1 || len(hash) != 64 {
		return Head{}, fmt.Errorf("audit: anchor must be <seq>:<64-hex hash>, got %q", s)
	}
	if _, err := hex.DecodeString(hash); err != nil {
		return Head{}, fmt.Errorf("audit: anchor hash is not hex: %w", err)
	}
	return Head{Seq: seq, Hash: strings.ToLower(hash)}, nil
}

// ErrTampered is wrapped by every verification failure.
var ErrTampered = errors.New("audit chain verification failed")

// Verifier checks records one at a time, in order, for a single tenant.
type Verifier struct {
	tenant      string
	head        Head
	count       int64
	anchor      *Head
	anchorFound bool
}

// NewVerifier starts verification of tenant's chain from genesis. A non-nil anchor is an
// externally published head the chain must still contain (detects tail truncation and
// whole-chain rewrites).
func NewVerifier(tenant string, anchor *Head) *Verifier {
	return &Verifier{tenant: tenant, head: Head{Seq: 0, Hash: GenesisHash}, anchor: anchor}
}

// Next verifies the next record in sequence.
func (v *Verifier) Next(r Record) error {
	switch {
	case r.TenantID != v.tenant:
		return fmt.Errorf("%w: seq %d belongs to tenant %s, not %s", ErrTampered, r.Seq, r.TenantID, v.tenant)
	case r.Seq != v.head.Seq+1:
		return fmt.Errorf("%w: expected seq %d, found %d (gap or reorder)", ErrTampered, v.head.Seq+1, r.Seq)
	case r.PrevHash != v.head.Hash:
		return fmt.Errorf("%w: seq %d prev_hash does not link to seq %d", ErrTampered, r.Seq, v.head.Seq)
	}
	if got := ComputeHash(r); got != r.Hash {
		return fmt.Errorf("%w: seq %d content does not match its hash", ErrTampered, r.Seq)
	}
	if v.anchor != nil && r.Seq == v.anchor.Seq {
		if r.Hash != v.anchor.Hash {
			return fmt.Errorf("%w: record %d does not match the external anchor", ErrTampered, r.Seq)
		}
		v.anchorFound = true
	}
	v.head = Head{Seq: r.Seq, Hash: r.Hash}
	v.count++
	return nil
}

// Finish returns the verified head, failing if an anchor was given but never reached.
func (v *Verifier) Finish() (Head, error) {
	if v.anchor != nil && !v.anchorFound {
		return v.head, fmt.Errorf("%w: anchor seq %d is beyond head %d (records truncated)",
			ErrTampered, v.anchor.Seq, v.head.Seq)
	}
	return v.head, nil
}

// Count is the number of records verified so far.
func (v *Verifier) Count() int64 { return v.count }
