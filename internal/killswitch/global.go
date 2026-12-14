package killswitch

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"

	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// ErrNotFound is returned for an unknown or expired lift request.
var ErrNotFound = errors.New("killswitch: not found")

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func uuidOK(s string) bool { return uuidRE.MatchString(s) }

// LiftRequest is the first half of a dual-control lift.
type LiftRequest struct {
	ID          string `json:"id"`
	RequestedBy string `json:"requested_by"` // subject only; the issuer stays internal
	Reason      string `json:"reason"`
}

// HaltGlobal stops the whole platform (killswitch.halt_global, MFA).
func (c *Controller) HaltGlobal(ctx context.Context, reason string) (Receipt, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return Receipt{}, errors.Join(ErrForbidden, err)
	}
	if err := c.authorize(ctx, "killswitch.halt_global", p, ""); err != nil {
		return Receipt{}, err
	}
	rc := c.auditFirst(ctx, audit.Event{Type: "killswitch.halt", Payload: map[string]any{
		"scope": "global", "reason": reason, "issued_by": p.Actor(),
	}})
	return rc, c.writeGlobal(ctx, &suryav1.HaltPayload{
		Scope: suryav1.HaltScope_HALT_SCOPE_GLOBAL, Action: suryav1.HaltAction_HALT_ACTION_HALT,
		Reason: reason, IssuedBy: p.Actor(),
	})
}

// writeGlobal writes the next global value with a compare-and-set on the revision, so two
// controllers can never interleave sequence numbers.
func (c *Controller) writeGlobal(ctx context.Context, pl *suryav1.HaltPayload) error {
	for range 5 {
		var rev, seq uint64
		e, err := c.global.Get(ctx, KeyGlobal)
		switch {
		case err == nil:
			rev = e.Revision()
			var sh suryav1.SignedHalt
			var cur suryav1.HaltPayload
			if proto.Unmarshal(e.Value(), &sh) == nil && proto.Unmarshal(sh.GetPayload(), &cur) == nil {
				seq = cur.GetSeq()
			}
		case !errors.Is(err, jetstream.ErrKeyNotFound):
			return errors.Join(ErrUnavailable, err)
		}
		last, err := c.lastStreamSeq(ctx)
		if err != nil {
			return errors.Join(ErrUnavailable, err)
		}
		// seq must be >= the revision this value lands at, or watchers treat it as a replay
		// (State.ApplyGlobal). The landing revision is the stream's next sequence.
		pl.Seq = max(seq, rev, last) + 1
		pl.IssuedAtUnixMs = c.cfg.Now().UnixMilli()
		val, err := c.sign(SignKind, pl)
		if err != nil {
			return err
		}
		if rev == 0 {
			_, err = c.global.Create(ctx, KeyGlobal, val)
		} else {
			_, err = c.global.Update(ctx, KeyGlobal, val, rev)
		}
		if err == nil {
			return nil
		}
		if !errors.Is(err, jetstream.ErrKeyExists) {
			return errors.Join(ErrUnavailable, err)
		}
	}
	return fmt.Errorf("%w: global state is changing concurrently", ErrUnavailable)
}

// lastStreamSeq is the last sequence of the global bucket's stream: deletes, purges and other
// keys advance it, so the key's own revision alone can lag behind it.
func (c *Controller) lastStreamSeq(ctx context.Context) (uint64, error) {
	st, err := c.global.Status(ctx)
	if err != nil {
		return 0, err
	}
	if s, ok := st.(interface{ StreamInfo() *jetstream.StreamInfo }); ok && s.StreamInfo() != nil {
		return s.StreamInfo().State.LastSeq, nil
	}
	return 0, nil
}

// RequestLift opens a lift request; a second operator must confirm it within 10 minutes.
func (c *Controller) RequestLift(ctx context.Context, reason string) (LiftRequest, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return LiftRequest{}, errors.Join(ErrForbidden, err)
	}
	if err := c.authorize(ctx, "killswitch.lift_global", p, ""); err != nil {
		return LiftRequest{}, err
	}
	lr := LiftRequest{ID: newID(), RequestedBy: p.Subject, Reason: reason}
	if err := c.cfg.Audit.Record(ctx, audit.Event{Type: "killswitch.lift.request", Payload: map[string]any{
		"lift_id": lr.ID, "reason": reason,
	}}); err != nil {
		return LiftRequest{}, errors.Join(ErrUnavailable, err)
	}
	val, err := c.sign(SignKind, &suryav1.HaltPayload{
		Scope: suryav1.HaltScope_HALT_SCOPE_GLOBAL, Action: suryav1.HaltAction_HALT_ACTION_RESUMED,
		Reason: reason, IssuedBy: p.Actor(), RunId: lr.ID, ConfirmedBy: []string{p.Actor()},
		IssuedAtUnixMs: c.cfg.Now().UnixMilli(),
	})
	if err != nil {
		return LiftRequest{}, err
	}
	if _, err := c.lifts.Create(ctx, lr.ID, val); err != nil {
		return LiftRequest{}, errors.Join(ErrUnavailable, err)
	}
	return lr, nil
}

// ConfirmLift is the second operator's confirmation; only then is RESUMED written. The audit
// append happens first and its failure aborts the lift (invariant 7 holds for lifting).
func (c *Controller) ConfirmLift(ctx context.Context, id string) error {
	p, err := tenancy.From(ctx)
	if err != nil {
		return errors.Join(ErrForbidden, err)
	}
	if !uuidOK(id) {
		return ErrNotFound
	}
	e, err := c.lifts.Get(ctx, id)
	if errors.Is(err, jetstream.ErrKeyNotFound) {
		return ErrNotFound
	}
	if err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	req, err := NewState(c.cfg.Trusted, 0, nil).Verify(e.Value())
	if err != nil || req.GetRunId() != id || len(req.GetConfirmedBy()) != 1 {
		return ErrNotFound // a request not written by a controller is never confirmable
	}
	requester := req.GetIssuedBy()
	if err := c.authorize(ctx, "killswitch.lift_global", p, subjectOf(requester)); err != nil {
		return err
	}
	if requester == p.Actor() {
		return fmt.Errorf("%w: a lift must be confirmed by a second operator", ErrForbidden)
	}
	if err := c.cfg.Audit.Record(ctx, audit.Event{Type: "killswitch.lift.confirm", Payload: map[string]any{
		"lift_id": id, "requested_by": requester, "reason": req.GetReason(),
	}}); err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	if err := c.lifts.Delete(ctx, id, jetstream.LastRevision(e.Revision())); err != nil {
		return ErrNotFound // confirmed concurrently or expired: single use
	}
	return c.writeGlobal(ctx, &suryav1.HaltPayload{
		Scope: suryav1.HaltScope_HALT_SCOPE_GLOBAL, Action: suryav1.HaltAction_HALT_ACTION_RESUMED,
		Reason: req.GetReason(), IssuedBy: p.Actor(), ConfirmedBy: []string{requester, p.Actor()},
	})
}

// subjectOf returns the subject part of an "<issuer>#<subject>" actor.
func subjectOf(actor string) string {
	for i := len(actor) - 1; i >= 0; i-- {
		if actor[i] == '#' {
			return actor[i+1:]
		}
	}
	return actor
}

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
