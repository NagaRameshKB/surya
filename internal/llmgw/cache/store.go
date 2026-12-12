package cache

import (
	"context"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Dims is the embedding size of the semantic index (migrations/0005_llm_cache.sql).
const Dims = 384

// Entry identifies one cacheable request.
type Entry struct {
	Partition     Digest
	Key           Digest // Derive(partition, "entry", canonical request)
	ModelAlias    string
	ContextDigest Digest    // Derive(partition, "context", all turns but the last)
	Embedding     []float32 // of the last user turn; nil disables semantic matching
}

// Hit describes a cache hit.
type Hit struct {
	Semantic   bool
	Similarity float64
}

// Store is the Postgres-backed cache. All access runs through tenancy.WithTx, so RLS confines
// it to the caller's tenant and environment in addition to the partition key.
type Store struct {
	DB        tenancy.Beginner
	KEK       KEK
	TTL       time.Duration
	Threshold float64 // minimum cosine similarity for a semantic hit
}

// ErrMiss is returned when nothing usable is cached.
var ErrMiss = errors.New("cache: miss")

func vectorLiteral(v []float32) (string, bool) {
	if len(v) != Dims {
		return "", false
	}
	var b strings.Builder
	b.WriteByte('[')
	for i, f := range v {
		if math.IsNaN(float64(f)) || math.IsInf(float64(f), 0) {
			return "", false
		}
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatFloat(float64(f), 'g', -1, 32))
	}
	b.WriteByte(']')
	return b.String(), true
}

func aad(partition, key Digest) []byte { return append(partition[:], key[:]...) }

// Get returns the cached payload for e: an exact match first, then (if e carries an
// embedding) the nearest semantic neighbour in the same partition, model and context.
// Any error other than a miss should be treated as a miss by callers (fail to safe path).
func (s *Store) Get(ctx context.Context, e Entry) ([]byte, Hit, error) {
	var out []byte
	var hit Hit
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		dk, err := s.KEK.dek(ctx, tx, false)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrMiss
		}
		if err != nil {
			return err
		}
		var keyID string
		var entryKey, nonce, ct []byte
		err = tx.QueryRow(ctx, `SELECT entry_key, key_id::text, nonce, ciphertext FROM surya.llm_cache
			WHERE entry_key = $1 AND partition = $2 AND expires_at > now()`, e.Key[:], e.Partition[:]).
			Scan(&entryKey, &keyID, &nonce, &ct)
		if errors.Is(err, pgx.ErrNoRows) {
			hit, err = s.nearest(ctx, tx, e, &entryKey, &keyID, &nonce, &ct)
		}
		if err != nil {
			return err
		}
		if keyID != dk.id {
			return ErrMiss // sealed under an erased key
		}
		var k Digest
		copy(k[:], entryKey)
		out, err = open(dk.key, nonce, ct, aad(e.Partition, k))
		if err != nil {
			return ErrMiss // tampered or moved between partitions
		}
		return nil
	})
	return out, hit, err
}

func (s *Store) nearest(ctx context.Context, tx pgx.Tx, e Entry, key *[]byte, keyID *string, nonce, ct *[]byte) (Hit, error) {
	vec, ok := vectorLiteral(e.Embedding)
	if !ok || s.Threshold <= 0 {
		return Hit{}, ErrMiss
	}
	var sim float64
	err := tx.QueryRow(ctx, `SELECT entry_key, key_id::text, nonce, ciphertext,
			1 - (embedding <=> $4::vector) AS sim
		FROM surya.llm_cache
		WHERE partition = $1 AND model_alias = $2 AND context_digest = $3
		  AND embedding IS NOT NULL AND expires_at > now()
		ORDER BY embedding <=> $4::vector LIMIT 1`,
		e.Partition[:], e.ModelAlias, e.ContextDigest[:], vec).Scan(key, keyID, nonce, ct, &sim)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && sim < s.Threshold) {
		return Hit{}, ErrMiss
	}
	if err != nil {
		return Hit{}, err
	}
	return Hit{Semantic: true, Similarity: sim}, nil
}

// Put seals payload and stores it under e. Callers decide cacheability (never tool calls,
// never tainted input, never write side effects); Put only enforces the TTL bound.
func (s *Store) Put(ctx context.Context, e Entry, payload []byte) error {
	ttl := s.TTL
	if ttl <= 0 || ttl > 7*24*time.Hour {
		ttl = 24 * time.Hour
	}
	var vec *string
	if v, ok := vectorLiteral(e.Embedding); ok {
		vec = &v
	}
	return tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		dk, err := s.KEK.dek(ctx, tx, true)
		if err != nil {
			return err
		}
		nonce, ct, err := seal(dk.key, payload, aad(e.Partition, e.Key))
		if err != nil {
			return err
		}
		p, _ := tenancy.From(ctx) // WithTx already validated it
		_, err = tx.Exec(ctx, `INSERT INTO surya.llm_cache (tenant_id, environment_id, entry_key,
				partition, model_alias, context_digest, embedding, key_id, nonce, ciphertext, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7::vector, $8, $9, $10, now() + make_interval(secs => $11))
			ON CONFLICT (tenant_id, environment_id, entry_key) DO UPDATE SET
				embedding = EXCLUDED.embedding, key_id = EXCLUDED.key_id, nonce = EXCLUDED.nonce,
				ciphertext = EXCLUDED.ciphertext, created_at = now(), expires_at = EXCLUDED.expires_at`,
			p.TenantID, p.EnvironmentID, e.Key[:], e.Partition[:], e.ModelAlias, e.ContextDigest[:],
			vec, dk.id, nonce, ct, ttl.Seconds())
		return err
	})
}
