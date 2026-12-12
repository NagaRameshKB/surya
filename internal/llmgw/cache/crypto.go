package cache

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// KEK is the key-encryption key that wraps every environment's data key. In production it
// comes from a KMS/HSM adapter; M2 loads it from a mounted secret.
type KEK struct {
	ID  string
	Key []byte // 32 bytes
}

// ErrKey covers missing, malformed or unusable keys.
var ErrKey = errors.New("cache: key unavailable")

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, ErrKey
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// seal returns nonce, ciphertext.
func seal(key, plaintext, aad []byte) ([]byte, []byte, error) {
	a, err := gcm(key)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, a.Seal(nil, nonce, plaintext, aad), nil
}

func open(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	a, err := gcm(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != a.NonceSize() {
		return nil, ErrKey
	}
	return a.Open(nil, nonce, ciphertext, aad)
}

// dataKey is an unwrapped environment DEK.
type dataKey struct {
	id  string
	key []byte
}

// wrapAAD binds a wrapped DEK to its tenant, environment and key id.
func wrapAAD(tenant, env, keyID string) []byte {
	return lp(lp(lp(nil, tenant), env), keyID)
}

// dek returns the environment's data key, creating it on first use. tx must come from
// tenancy.WithTx, so RLS confines the lookup to the caller's tenant and environment.
func (k KEK) dek(ctx context.Context, tx pgx.Tx, create bool) (dataKey, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return dataKey{}, err
	}
	var id, kekID string
	var wrapped []byte
	err = tx.QueryRow(ctx, `SELECT key_id::text, kek_id, wrapped_dek FROM surya.tenant_data_keys`).
		Scan(&id, &kekID, &wrapped)
	if errors.Is(err, pgx.ErrNoRows) && create {
		return k.newDEK(ctx, tx, p)
	}
	if err != nil {
		return dataKey{}, err
	}
	if kekID != k.ID || len(wrapped) != 60 {
		return dataKey{}, fmt.Errorf("%w: wrapped under unknown KEK %q", ErrKey, kekID)
	}
	key, err := open(k.Key, wrapped[:12], wrapped[12:], wrapAAD(p.TenantID, p.EnvironmentID, id))
	if err != nil {
		return dataKey{}, fmt.Errorf("%w: unwrap: %v", ErrKey, err)
	}
	return dataKey{id: id, key: key}, nil
}

func (k KEK) newDEK(ctx context.Context, tx pgx.Tx, p tenancy.Principal) (dataKey, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return dataKey{}, err
	}
	var id string
	if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
		return dataKey{}, err
	}
	nonce, ct, err := seal(k.Key, key, wrapAAD(p.TenantID, p.EnvironmentID, id))
	if err != nil {
		return dataKey{}, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO surya.tenant_data_keys
		(tenant_id, environment_id, key_id, kek_id, wrapped_dek) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT DO NOTHING`, p.TenantID, p.EnvironmentID, id, k.ID, append(nonce, ct...))
	if err != nil {
		return dataKey{}, err
	}
	if tag.RowsAffected() == 0 { // lost a creation race: use the winner's key
		return k.dek(ctx, tx, false)
	}
	return dataKey{id: id, key: key}, nil
}

// EraseEnvironmentKey deletes the caller environment's data key and purges its entries.
// After the key row is gone, no copy of the cache (replica, backup, dump) can be decrypted.
// Callers must authorize this as environment.manage before calling it.
func EraseEnvironmentKey(ctx context.Context, db tenancy.Beginner) error {
	return tenancy.WithTx(ctx, db, func(tx pgx.Tx) error {
		for _, q := range []string{
			`DELETE FROM surya.tenant_data_keys`,
			`DELETE FROM surya.llm_cache`,
			`DELETE FROM surya.llm_plan_cache`,
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
}
