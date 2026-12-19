package hitl

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Status is what the requester of an approval may see while waiting (G3 of
// docs/design/client-adapters.md): the outcome and the deadline. No arguments, reviewer or
// reason, so an agent identity never needs the reviewer inbox (hitl.read) and reviewer text
// never reaches a model.
type Status struct {
	Status    string    `json:"status"` // pending | approved | rejected | consumed | expired
	ExpiresAt time.Time `json:"expires_at"`
}

// MaxStatusWait bounds a long-poll; PollInterval is how often it re-reads the row.
const (
	MaxStatusWait = 30 * time.Second
	PollInterval  = 500 * time.Millisecond
)

// StatusOf returns the status of approval id for run runID, only to the approval's
// requester in the caller's tenant and environment. Anyone else gets ErrNotFound, like an
// unknown id. With wait > 0 it returns as soon as the approval is no longer pending, or after
// wait (at most MaxStatusWait).
func (s *Store) StatusOf(ctx context.Context, runID, id string, wait time.Duration) (Status, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return Status{}, errors.Join(ErrForbidden, err)
	}
	if runID == "" {
		return Status{}, ErrNotFound
	}
	wait = min(wait, MaxStatusWait)
	deadline := time.Now().Add(wait)
	for {
		st, err := s.status(ctx, p.Subject, runID, id)
		if err != nil || st.Status != "pending" || !time.Now().Before(deadline) {
			return st, err
		}
		select {
		case <-ctx.Done():
			return st, nil
		case <-time.After(min(PollInterval, time.Until(deadline))):
		}
	}
}

func (s *Store) status(ctx context.Context, subject, runID, id string) (Status, error) {
	var st Status
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT status, expires_at FROM surya.hitl_approvals
			WHERE id::text = $1 AND run_id = $2 AND requested_by = $3`, id, runID, subject).Scan(&st.Status, &st.ExpiresAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return st, ErrNotFound
	}
	if err == nil && st.Status == "pending" && !s.now().Before(st.ExpiresAt) {
		st.Status = "expired"
	}
	return st, err
}

// statusRoute serves GET /v1/runs/{run}/approvals/{id}?wait=<seconds>.
func (s *Store) statusRoute(w http.ResponseWriter, r *http.Request) {
	var wait time.Duration
	if v := r.URL.Query().Get("wait"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > int(MaxStatusWait/time.Second) {
			httpx.WriteJSON(w, http.StatusBadRequest, errBody("wait must be 0..30 seconds"))
			return
		}
		wait = time.Duration(n) * time.Second
	}
	st, err := s.StatusOf(r.Context(), r.PathValue("run"), r.PathValue("id"), wait)
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, st)
}
