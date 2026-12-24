package killswitch

import (
	"context"
	"errors"
	"fmt"

	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
)

// write puts the next value of key with a compare-and-set on the revision, so two controllers
// can never interleave sequence numbers. check, if any, sees the current entry (nil: none) on
// every attempt; its error ends the write.
func (c *Controller) write(ctx context.Context, kv jetstream.KeyValue, key string, pl *suryav1.HaltPayload,
	check func(cur jetstream.KeyValueEntry) error,
) error {
	for range 5 {
		var rev, seq uint64
		e, err := kv.Get(ctx, key)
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
		if check != nil {
			if err := check(e); err != nil {
				return err
			}
		}
		last, err := lastStreamSeq(ctx, kv)
		if err != nil {
			return errors.Join(ErrUnavailable, err)
		}
		// seq must be >= the revision this value lands at, or watchers treat it as a replay
		// (State.ApplyGlobal, State.ApplyAgent). The landing revision is the stream's next sequence.
		pl.Seq = max(seq, rev, last) + 1
		pl.IssuedAtUnixMs = c.cfg.Now().UnixMilli()
		val, err := c.sign(SignKind, pl)
		if err != nil {
			return err
		}
		var landed uint64
		if rev == 0 {
			landed, err = kv.Create(ctx, key, val)
		} else {
			landed, err = kv.Update(ctx, key, val, rev)
		}
		if err == nil && landed <= pl.Seq {
			return nil
		}
		// Either the key changed, or another key's write came first and moved the stream past seq.
		if err != nil && !errors.Is(err, jetstream.ErrKeyExists) {
			return errors.Join(ErrUnavailable, err)
		}
	}
	return fmt.Errorf("%w: halt state is changing concurrently", ErrUnavailable)
}

// lastStreamSeq is the last sequence of a bucket's stream: deletes, purges and other keys
// advance it, so a key's own revision alone can lag behind it.
func lastStreamSeq(ctx context.Context, kv jetstream.KeyValue) (uint64, error) {
	st, err := kv.Status(ctx)
	if err != nil {
		return 0, err
	}
	if s, ok := st.(interface{ StreamInfo() *jetstream.StreamInfo }); ok && s.StreamInfo() != nil {
		return s.StreamInfo().State.LastSeq, nil
	}
	return 0, nil
}
