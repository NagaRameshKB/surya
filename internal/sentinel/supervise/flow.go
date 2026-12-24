package supervise

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/gob"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/sentinel"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Bounds of a stored flow. What is dropped was scored when it came in, and the score never falls.
const (
	maxFlow  = 256 << 10 // all texts and their overhead
	maxText  = 64 << 10  // one text
	overhead = 160       // of one segment, roughly
)

const sealLabel = "surya external run flow v1"

var errSeal = errors.New("supervise: the run's flow does not open")

// stored is a run's flow as kept in surya.agent_run_flows.
type stored struct {
	Segments []sentinel.Segment
	Memo     *sentinel.Memo
	Trimmed  bool // a call was dropped: the run teaches no baseline
}

// Sealer encrypts flows under a key derived from the KEK, bound to their run.
type Sealer struct{ aead cipher.AEAD }

// NewSealer derives the key from a 32-byte KEK.
func NewSealer(kek []byte) (*Sealer, error) {
	if len(kek) != 32 {
		return nil, fmt.Errorf("supervise: KEK must be 32 bytes")
	}
	key, err := hkdf.Key(sha256.New, kek, nil, sealLabel, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	return &Sealer{aead: aead}, err
}

func aad(p tenancy.Principal, run string) []byte {
	return []byte(p.TenantID + "|" + p.EnvironmentID + "|" + run)
}

func (s *Sealer) seal(p tenancy.Principal, run string, f stored) ([]byte, error) {
	var plain bytes.Buffer // gob keeps texts as they are; JSON would escape some to six times their size
	if err := gob.NewEncoder(&plain).Encode(f); err != nil {
		return nil, err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, plain.Bytes(), aad(p, run)), nil
}

func (s *Sealer) open(p tenancy.Principal, run string, sealed []byte) (stored, error) {
	var f stored
	n := s.aead.NonceSize()
	if len(sealed) < n {
		return f, errSeal
	}
	plain, err := s.aead.Open(nil, sealed[:n], sealed[n:], aad(p, run))
	if err != nil {
		return f, errSeal
	}
	err = gob.NewDecoder(bytes.NewReader(plain)).Decode(&f)
	return f, err
}

// update changes the flow of the run in ctx under its row lock. It returns the changed flow,
// before trimming, and the run's score so far.
func (m *Monitor) update(ctx context.Context, change func(*stored)) (f stored, score float64, err error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return f, 0, err
	}
	run := tenancy.RunFrom(ctx)
	err = tenancy.WithTx(ctx, m.DB, func(tx pgx.Tx) error {
		empty, err := m.Sealer.seal(p, run, stored{})
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO surya.agent_run_flows (tenant_id, environment_id, run_id, sealed)
			VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`, p.TenantID, p.EnvironmentID, run, empty); err != nil {
			return err
		}
		var sealed []byte
		var marks []string
		if err := tx.QueryRow(ctx, `SELECT sealed, score::float8, marks FROM surya.agent_run_flows WHERE run_id = $1 FOR UPDATE`, run).
			Scan(&sealed, &score, &marks); err != nil {
			return err
		}
		if f, err = m.Sealer.open(p, run, sealed); err != nil {
			return err
		}
		fl := sentinel.Flow{Memo: f.Memo}
		fl.Mark(marks, "in a model's answer")
		f.Memo = fl.Memo
		change(&f)
		if sealed, err = m.Sealer.seal(p, run, f.trim()); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE surya.agent_run_flows SET sealed = $2, updated_at = clock_timestamp() WHERE run_id = $1`, run, sealed)
		return err
	})
	return f, score, err
}

// trim bounds the flow. The oldest outputs lose their text first, then the oldest calls, and
// then whole segments go. One empty output stays, so the run still counts as having read
// untrusted content.
func (f stored) trim() stored {
	out := stored{Memo: f.Memo, Segments: make([]sentinel.Segment, len(f.Segments)), Trimmed: f.Trimmed}
	size := 0
	for i, s := range f.Segments {
		if len(s.Text) > maxText {
			out.Trimmed = out.Trimmed || s.Kind != sentinel.KindToolOutput
			s.Text = strings.ToValidUTF8(s.Text[:maxText], "")
		}
		out.Segments[i] = s
		size += cost(s)
	}
	for _, outputs := range []bool{true, false} {
		for i := range out.Segments {
			s := &out.Segments[i]
			if size <= maxFlow {
				return out
			}
			if s.Text != "" && (s.Kind == sentinel.KindToolOutput) == outputs {
				size -= len(s.Text)
				s.Text = ""
				out.Trimmed = out.Trimmed || !outputs
			}
		}
	}
	drop := 0
	for ; size > maxFlow && drop < len(out.Segments); drop++ {
		size -= cost(out.Segments[drop])
	}
	if drop > 0 {
		out.Trimmed = true
		out.Segments = append([]sentinel.Segment{{Kind: sentinel.KindToolOutput}}, out.Segments[drop:]...)
	}
	return out
}

func cost(s sentinel.Segment) int {
	n := len(s.Text) + overhead
	for _, v := range s.Values {
		n += len(v) + 2
	}
	return n
}

func (f *stored) add(s sentinel.Segment) {
	fl := sentinel.Flow{Segments: f.Segments, Memo: f.Memo}
	fl.Append(s)
	f.Segments, f.Memo = fl.Segments, fl.Memo
}
