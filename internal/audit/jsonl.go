package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// ExportJSONL writes tenant's chain as one JSON record per line, for offline verification.
func ExportJSONL(ctx context.Context, db tenancy.Beginner, tenantID string, w io.Writer) (int64, error) {
	enc := json.NewEncoder(w)
	var n int64
	err := ReadChain(ctx, db, tenantID, func(r Record) error {
		n++
		return enc.Encode(r)
	})
	return n, err
}

// VerifyJSONL verifies an exported chain without any database access.
func VerifyJSONL(r io.Reader, tenantID string, anchor *Head) (Head, int64, error) {
	v := NewVerifier(tenantID, anchor)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		var rec Record
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			return Head{}, v.Count(), fmt.Errorf("%w: line %d: %v", ErrTampered, line, err)
		}
		if err := v.Next(rec); err != nil {
			return Head{}, v.Count(), err
		}
	}
	if err := sc.Err(); err != nil {
		return Head{}, v.Count(), err
	}
	h, err := v.Finish()
	return h, v.Count(), err
}

// VerifyDB verifies tenant's chain directly from the database.
func VerifyDB(ctx context.Context, db tenancy.Beginner, tenantID string, anchor *Head) (Head, int64, error) {
	v := NewVerifier(tenantID, anchor)
	if err := ReadChain(ctx, db, tenantID, v.Next); err != nil {
		return Head{}, v.Count(), err
	}
	h, err := v.Finish()
	return h, v.Count(), err
}
